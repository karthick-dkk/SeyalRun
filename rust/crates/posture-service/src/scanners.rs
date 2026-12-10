//! The four built-in vulnerability-scanner plugins (port of
//! `app/plugins/scanners/{generic,native,openscap,vuls}.py`) plus the static plugin
//! registry that replaces Python's import-time `discover_plugins`.
//!
//! * `generic` (CSV / CycloneDX VEX / SARIF), `vuls` and `openscap` parse an uploaded
//!   result file into [`ScanRecord`]s through [`Scanner::parse`]. The returned iterator is
//!   lazy like the Python generator (nothing is read before the first `next`); CSV streams
//!   row by row, the JSON and XML formats are parsed completely before the first record is
//!   produced, exactly as in Python. An `Err` item ends the stream (a Python exception
//!   raised mid-iteration).
//! * `native` has no file: the DB layer must load the host's installed packages and the
//!   feed rows and call [`native::canonical_packages`] and [`native::match_host`] (see the
//!   module docs there).
//!
//! KNOWN-DIFF (all of them): see the notes in `scanutil.rs` (gzip/zlib wording, `\d`),
//! `pyval.rs` (`NaN`/`Infinity` tokens are not accepted by the JSON decoder),
//! the module docs of [`xml`] (expat error positions) and [`registry`] (plugins are
//! compiled in, not imported).

use crate::pluginbase::{HostRef, PluginMeta, ScanFail, ScanParseError, ScanRecord};
use crate::pyval::{py_repr, py_str, py_strip, truthy};
use crate::refs::{safe_urls, safe_urls_json};
use crate::risk::{clean_cvss, clean_cvss_value, FloatOverflow};
use crate::scanutil::{
    clip, clip_str, cve_str, cve_value, find_cves, head_chars, io_exc, open_text, sniff, TextErr,
    TextReader,
};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Records a parser yields; an `Err` is the exception that ended the generator.
pub type RecordIter = Box<dyn Iterator<Item = Result<ScanRecord, ScanFail>> + Send>;

/// `VulnScanner`: a vulnerability-result source for the posture service.
pub trait Scanner: Send + Sync {
    /// Registry key (`name`).
    fn name(&self) -> &'static str;
    /// `builtin` or `plugin`.
    fn kind(&self) -> &'static str {
        "plugin"
    }
    fn accepts_upload(&self) -> bool {
        true
    }
    fn formats(&self) -> &'static [&'static str] {
        &[]
    }
    /// What `describe_plugins` reads off the Python class.
    fn meta(&self) -> PluginMeta;
    /// Stream the records of the file at `path` (blocking I/O; call off the async
    /// runtime). The base class raises `NotImplementedError`.
    fn parse(&self, _path: &Path) -> RecordIter {
        Box::new(std::iter::once(Err(ScanFail::Unhandled(
            "NotImplementedError".into(),
        ))))
    }
}

// ============================================================================
// Python-semantics helpers over decoded JSON
// ============================================================================

type R<T> = Result<T, ScanFail>;
static NULL: Value = Value::Null;

/// `type(v).__name__`.
fn tn(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            let t = n.to_string();
            if t.contains(['.', 'e', 'E']) {
                "float"
            } else {
                "int"
            }
        }
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

fn is_dict(v: &Value) -> bool {
    v.is_object()
}

/// `v.get(key)`: AttributeError unless `v` is a dict. Missing -> `None` (JSON null).
fn get<'a>(v: &'a Value, key: &str) -> R<&'a Value> {
    match v {
        Value::Object(m) => Ok(m.get(key).unwrap_or(&NULL)),
        other => Err(ScanFail::py(
            "AttributeError",
            format!("'{}' object has no attribute 'get'", tn(other)),
        )),
    }
}

/// `(v or {}).get(key)`.
fn oget<'a>(v: &'a Value, key: &str) -> R<&'a Value> {
    if truthy(v) {
        get(v, key)
    } else {
        Ok(&NULL)
    }
}

/// `d.get(key)` on a known dict.
fn dg<'a>(m: &'a Map<String, Value>, key: &str) -> &'a Value {
    m.get(key).unwrap_or(&NULL)
}

/// `a or b or ...`: the first truthy value, else the last one.
fn or_<'a>(vals: &[&'a Value]) -> &'a Value {
    for v in vals {
        if truthy(v) {
            return v;
        }
    }
    vals.last().copied().unwrap_or(&NULL)
}

/// `for x in v` over a decoded value.
fn iter_of(v: &Value) -> R<Vec<Cow<'_, Value>>> {
    match v {
        Value::Array(a) => Ok(a.iter().map(Cow::Borrowed).collect()),
        Value::String(s) => Ok(s
            .chars()
            .map(|c| Cow::Owned(Value::String(c.to_string())))
            .collect()),
        Value::Object(m) => Ok(m
            .keys()
            .map(|k| Cow::Owned(Value::String(k.clone())))
            .collect()),
        other => Err(ScanFail::py(
            "TypeError",
            format!("'{}' object is not iterable", tn(other)),
        )),
    }
}

/// `for x in v or []`.
fn iter_or(v: &Value) -> R<Vec<Cow<'_, Value>>> {
    if truthy(v) {
        iter_of(v)
    } else {
        Ok(Vec::new())
    }
}

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}

/// `clean_cvss(value)` with the unhandled `OverflowError` mapped to a failure.
fn cvss_of(v: &Value) -> R<Option<f64>> {
    clean_cvss_value(v).map_err(|FloatOverflow| {
        ScanFail::Unhandled("OverflowError: int too large to convert to float".into())
    })
}

/// `x[:n] or None` for an already stripped string.
fn nonempty(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// First integer literal with more than 4300 digits in `v` (CPython refuses to convert it
/// while decoding): its digit count.
fn huge_int(v: &Value) -> Option<usize> {
    match v {
        Value::Number(n) => {
            let t = n.to_string();
            let d = t.trim_start_matches('-');
            if d.bytes().all(|b| b.is_ascii_digit()) && d.len() > 4300 {
                Some(d.len())
            } else {
                None
            }
        }
        Value::Array(a) => a.iter().find_map(huge_int),
        Value::Object(m) => m.values().find_map(huge_int),
        _ => None,
    }
}

// ============================================================================
// Incremental JSON reader (port of app/jsonstream.py)
// ============================================================================

/// Why a [`Lazy`] operation failed.
#[derive(Debug)]
pub enum LzErr {
    /// `JsonStreamError(text)`.
    Stream(String),
    /// `UnicodeDecodeError`.
    Decode,
    /// Any other exception.
    Fail(ScanFail),
}

impl From<ScanFail> for LzErr {
    fn from(f: ScanFail) -> Self {
        LzErr::Fail(f)
    }
}

impl From<TextErr> for LzErr {
    fn from(e: TextErr) -> Self {
        match e {
            TextErr::Decode => LzErr::Decode,
            TextErr::Io(e) => LzErr::Fail(io_fail(&e)),
        }
    }
}

/// An I/O error as the exception `spool_records` would see.
pub fn io_fail(e: &std::io::Error) -> ScanFail {
    let (ty, msg) = io_exc(e);
    if ty == "error" {
        ScanFail::Unhandled(format!("zlib.error: {msg}"))
    } else {
        ScanFail::Py { ty, msg }
    }
}

type LR<T> = Result<T, LzErr>;

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

const MAX_NEST: usize = 480;

/// Python's `Lazy` (see `app/jsonstream.py`): walks the outer structure itself and
/// decodes one member at a time.
pub struct Lazy {
    fp: TextReader,
    buf: Vec<char>,
    pos: usize,
    eof: bool,
    max_value: usize,
    chunk: usize,
}

/// Iteration state of `members()`.
#[derive(Default)]
pub struct Members {
    started: bool,
}

/// Iteration state of `items()`.
#[derive(Default)]
pub struct Items {
    started: bool,
}

impl Lazy {
    pub fn new(fp: TextReader) -> Self {
        Lazy {
            fp,
            buf: Vec::new(),
            pos: 0,
            eof: false,
            max_value: 32 * 1024 * 1024,
            chunk: 256 * 1024,
        }
    }

    fn fill(&mut self, want: usize) -> LR<bool> {
        if self.eof {
            return Ok(false);
        }
        let data = self.fp.read(self.chunk.max(want))?;
        if data.is_empty() {
            self.eof = true;
            return Ok(false);
        }
        self.buf.drain(..self.pos);
        self.pos = 0;
        self.buf.extend(data);
        Ok(true)
    }

    /// Next non-blank character without consuming it ('\0' stands for end of file).
    pub fn peek(&mut self) -> LR<Option<char>> {
        loop {
            while self.pos < self.buf.len() && is_ws(self.buf[self.pos]) {
                self.pos += 1;
            }
            if self.pos < self.buf.len() {
                return Ok(Some(self.buf[self.pos]));
            }
            if !self.fill(0)? {
                return Ok(None);
            }
        }
    }

    fn found(got: Option<char>) -> String {
        match got {
            Some(c) => py_repr(&Value::String(c.to_string())),
            None => "'end of file'".to_string(),
        }
    }

    fn expect(&mut self, ch: char) -> LR<()> {
        let got = self.peek()?;
        if got != Some(ch) {
            return Err(LzErr::Stream(format!(
                "expected {}, found {}",
                py_repr(&Value::String(ch.to_string())),
                Self::found(got)
            )));
        }
        self.pos += 1;
        Ok(())
    }

    /// `json.JSONDecoder().raw_decode(buf, pos)` over the buffered text: the value and
    /// the index just past it, or the decoder's message.
    fn raw_decode(&self) -> Result<(Value, usize), LzErr> {
        use crate::pyval::{loads, JsonErr, LoadErr};
        let rest = &self.buf[self.pos..];
        let total = rest.len();
        match rest.first() {
            Some('{' | '[' | '"' | '-' | 't' | 'f' | 'n' | '0'..='9') => {}
            _ => return Err(LzErr::Stream("Expecting value".into())),
        }
        let mut w = total.min(1024);
        loop {
            let text: String = rest[..w].iter().collect();
            let res = match loads(text.as_bytes()) {
                Ok(v) => Ok((v, w)),
                Err(LoadErr::Json(JsonErr { msg: "Extra data", pos })) => {
                    let head: String = rest[..pos.min(w)].iter().collect();
                    let trimmed = head.trim_end_matches(is_ws);
                    let n = trimmed.chars().count();
                    loads(trimmed.as_bytes()).map(|v| (v, n))
                }
                Err(e) => Err(e),
            };
            match res {
                Ok((v, end)) => {
                    let end = {
                        // `Ok` from the whole window: drop trailing blanks.
                        let t: String = rest[..end].iter().collect();
                        t.trim_end_matches(is_ws).chars().count()
                    };
                    let scalar_number = !matches!(v, Value::Object(_) | Value::Array(_) | Value::String(_) | Value::Null | Value::Bool(_));
                    if w < total && scalar_number && end + 8 > w {
                        w = (w * 2).min(total);
                        continue;
                    }
                    return Ok((v, self.pos + end));
                }
                Err(e) => {
                    if w < total {
                        w = (w * 2).min(total);
                        continue;
                    }
                    return match e {
                        LoadErr::Json(j) => Err(LzErr::Stream(j.msg.to_string())),
                        LoadErr::Decode => Err(LzErr::Fail(ScanFail::Unhandled(
                            "RecursionError: maximum recursion depth exceeded".into(),
                        ))),
                    };
                }
            }
        }
    }

    pub fn value(&mut self) -> LR<Value> {
        self.peek()?;
        loop {
            match self.raw_decode() {
                Err(LzErr::Stream(msg)) => {
                    if self.eof {
                        return Err(LzErr::Stream(format!("invalid JSON: {msg}")));
                    }
                    if self.buf.len() - self.pos > self.max_value {
                        return Err(LzErr::Stream(format!(
                            "a single JSON value exceeds {} bytes",
                            self.max_value
                        )));
                    }
                    let want = self.buf.len() - self.pos;
                    self.fill(want)?;
                }
                Err(e) => return Err(e),
                Ok((val, end)) => {
                    if end >= self.buf.len()
                        && !self.eof
                        && !matches!(val, Value::Object(_) | Value::Array(_) | Value::String(_))
                        && self.fill(0)?
                    {
                        continue;
                    }
                    self.pos = end;
                    if let Some(n) = huge_int(&val) {
                        return Err(LzErr::Fail(ScanFail::py(
                            "ValueError",
                            format!(
                                "Exceeds the limit (4300 digits) for integer string conversion: value has {n} digits; use sys.set_int_max_str_digits() to increase the limit"
                            ),
                        )));
                    }
                    return Ok(val);
                }
            }
        }
    }

    pub fn skip(&mut self) -> LR<()> {
        self.skip_depth(0)
    }

    fn skip_depth(&mut self, depth: usize) -> LR<()> {
        if depth > MAX_NEST {
            return Err(LzErr::Fail(ScanFail::Unhandled(
                "RecursionError: maximum recursion depth exceeded".into(),
            )));
        }
        match self.peek()? {
            Some('{') => {
                let mut m = Members::default();
                while self.next_key(&mut m)?.is_some() {
                    self.skip_depth(depth + 1)?;
                }
            }
            Some('[') => {
                let mut it = Items::default();
                while self.next_item(&mut it)? {
                    self.skip_depth(depth + 1)?;
                }
            }
            _ => {
                self.value()?;
            }
        }
        Ok(())
    }

    /// `members()`: the next key of the current object (its value must be consumed
    /// before the next call), `None` at the closing brace.
    pub fn next_key(&mut self, st: &mut Members) -> LR<Option<String>> {
        if !st.started {
            self.expect('{')?;
            if self.peek()? == Some('}') {
                self.pos += 1;
                return Ok(None);
            }
            st.started = true;
        } else {
            let ch = self.peek()?;
            self.pos += 1;
            if ch == Some('}') {
                return Ok(None);
            }
            if ch != Some(',') {
                return Err(LzErr::Stream(format!(
                    "expected ',' or '}}', found {}",
                    Self::found(ch)
                )));
            }
        }
        match self.value()? {
            Value::String(k) => {
                self.expect(':')?;
                Ok(Some(k))
            }
            _ => Err(LzErr::Stream("object key is not a string".into())),
        }
    }

    /// `items()`: true while another element follows (it must be consumed before the
    /// next call).
    pub fn next_item(&mut self, st: &mut Items) -> LR<bool> {
        if !st.started {
            self.expect('[')?;
            if self.peek()? == Some(']') {
                self.pos += 1;
                return Ok(false);
            }
            st.started = true;
            return Ok(true);
        }
        let ch = self.peek()?;
        self.pos += 1;
        match ch {
            Some(']') => Ok(false),
            Some(',') => Ok(true),
            other => Err(LzErr::Stream(format!(
                "expected ',' or ']', found {}",
                Self::found(other)
            ))),
        }
    }
}

/// Map a streaming failure to what the plugin raises:
/// `JsonStreamError` -> `ScanParseError("{prefix}: {text}")`,
/// `UnicodeDecodeError` -> `ScanParseError(decode_msg)`.
fn lz_fail(e: LzErr, prefix: &str, decode_msg: &str) -> ScanFail {
    match e {
        LzErr::Stream(m) => ScanFail::parse(format!("{prefix}: {m}")),
        LzErr::Decode => ScanFail::parse(decode_msg),
        LzErr::Fail(f) => f,
    }
}

// ============================================================================
// Python csv.reader (excel dialect), line by line
// ============================================================================

/// `csv.reader(fp)` with the default dialect over a `newline=""` text stream.
pub struct CsvReader {
    fp: TextReader,
}

/// Why `next(reader)` failed.
pub enum CsvErr {
    /// `csv.Error(text)`.
    Csv(String),
    Decode,
    Fail(ScanFail),
}

const FIELD_LIMIT: usize = 131_072;

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    StartRecord,
    StartField,
    InField,
    InQuoted,
    QuoteInQuoted,
    EatCrNl,
}

impl CsvReader {
    pub fn new(fp: TextReader) -> Self {
        CsvReader { fp }
    }

    /// `next(reader)`: the next row, `None` at the end.
    pub fn next_row(&mut self) -> Result<Option<Vec<String>>, CsvErr> {
        let mut fields: Vec<String> = Vec::new();
        let mut field = String::new();
        let mut flen = 0usize;
        let mut st = St::StartRecord;
        loop {
            let line = match self.fp.readline() {
                Ok(l) => l,
                Err(TextErr::Decode) => return Err(CsvErr::Decode),
                Err(TextErr::Io(e)) => return Err(CsvErr::Fail(io_fail(&e))),
            };
            let Some(line) = line else {
                if flen != 0 || st == St::InQuoted {
                    fields.push(std::mem::take(&mut field));
                    return Ok(Some(fields));
                }
                return Ok(None);
            };
            let mut push_char = |c: char, field: &mut String, flen: &mut usize| -> Result<(), CsvErr> {
                if *flen >= FIELD_LIMIT {
                    return Err(CsvErr::Csv(format!(
                        "field larger than field limit ({FIELD_LIMIT})"
                    )));
                }
                field.push(c);
                *flen += 1;
                Ok(())
            };
            // `None` is the end-of-line sentinel.
            let chars = line.chars().map(Some).chain(std::iter::once(None));
            for c in chars {
                let nl = matches!(c, Some('\n' | '\r'));
                match st {
                    St::StartRecord => {
                        if c.is_none() {
                            continue;
                        }
                        if nl {
                            st = St::EatCrNl;
                            continue;
                        }
                        st = St::StartField;
                        // fall through to START_FIELD
                        self.start_field(c, &mut st, &mut fields, &mut field, &mut flen, &mut push_char)?;
                    }
                    St::StartField => {
                        self.start_field(c, &mut st, &mut fields, &mut field, &mut flen, &mut push_char)?;
                    }
                    St::InField => {
                        if nl || c.is_none() {
                            fields.push(std::mem::take(&mut field));
                            flen = 0;
                            st = if c.is_none() { St::StartRecord } else { St::EatCrNl };
                        } else if c == Some(',') {
                            fields.push(std::mem::take(&mut field));
                            flen = 0;
                            st = St::StartField;
                        } else if let Some(ch) = c {
                            push_char(ch, &mut field, &mut flen)?;
                        }
                    }
                    St::InQuoted => match c {
                        None => {}
                        Some('"') => st = St::QuoteInQuoted,
                        Some(ch) => push_char(ch, &mut field, &mut flen)?,
                    },
                    St::QuoteInQuoted => {
                        if c == Some('"') {
                            push_char('"', &mut field, &mut flen)?;
                            st = St::InQuoted;
                        } else if c == Some(',') {
                            fields.push(std::mem::take(&mut field));
                            flen = 0;
                            st = St::StartField;
                        } else if nl || c.is_none() {
                            fields.push(std::mem::take(&mut field));
                            flen = 0;
                            st = if c.is_none() { St::StartRecord } else { St::EatCrNl };
                        } else if let Some(ch) = c {
                            push_char(ch, &mut field, &mut flen)?;
                            st = St::InField;
                        }
                    }
                    St::EatCrNl => {
                        if nl {
                        } else if c.is_none() {
                            st = St::StartRecord;
                        } else {
                            return Err(CsvErr::Csv(
                                "new-line character seen in unquoted field - do you need to open the file with newline=''?".into(),
                            ));
                        }
                    }
                }
            }
            if st == St::StartRecord {
                return Ok(Some(fields));
            }
        }
    }

    #[allow(clippy::type_complexity)]
    fn start_field(
        &self,
        c: Option<char>,
        st: &mut St,
        fields: &mut Vec<String>,
        field: &mut String,
        flen: &mut usize,
        push_char: &mut impl FnMut(char, &mut String, &mut usize) -> Result<(), CsvErr>,
    ) -> Result<(), CsvErr> {
        let nl = matches!(c, Some('\n' | '\r'));
        if nl || c.is_none() {
            fields.push(std::mem::take(field));
            *flen = 0;
            *st = if c.is_none() { St::StartRecord } else { St::EatCrNl };
        } else if c == Some('"') {
            *st = St::InQuoted;
        } else if c == Some(',') {
            fields.push(std::mem::take(field));
            *flen = 0;
        } else if let Some(ch) = c {
            push_char(ch, field, flen)?;
            *st = St::InField;
        }
        Ok(())
    }
}

// ============================================================================
// Shared pieces for the file parsers
// ============================================================================

/// `\s` of Python `str` patterns.
fn is_space(c: char) -> bool {
    crate::pyval::is_py_space(c)
}

/// `\w` of Python `str` patterns (alphanumerics and underscore).
fn is_word(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// Lazily evaluated record stream (the Python generator): `init` runs on the first
/// `next` and yields everything, or the exception that stopped it.
struct Eager {
    init: Option<Box<dyn FnOnce() -> R<Vec<ScanRecord>> + Send>>,
    out: std::vec::IntoIter<ScanRecord>,
    failed: bool,
}

impl Eager {
    fn boxed(init: impl FnOnce() -> R<Vec<ScanRecord>> + Send + 'static) -> RecordIter {
        Box::new(Eager {
            init: Some(Box::new(init)),
            out: Vec::new().into_iter(),
            failed: false,
        })
    }
}

impl Iterator for Eager {
    type Item = Result<ScanRecord, ScanFail>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(init) = self.init.take() {
            match init() {
                Ok(v) => self.out = v.into_iter(),
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            }
        }
        if self.failed {
            return None;
        }
        self.out.next().map(Ok)
    }
}

/// Percent-decode one ASCII run to bytes (`unquote_to_bytes`) and decode them leniently.
fn unquote_run(run: &[u8], out: &mut String) {
    let mut bytes = Vec::with_capacity(run.len());
    let mut i = 0;
    while i < run.len() {
        if run[i] == b'%' {
            let h = |x: Option<&u8>| x.and_then(|&x| (x as char).to_digit(16));
            if let (Some(hi), Some(lo)) = (h(run.get(i + 1)), h(run.get(i + 2))) {
                bytes.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        bytes.push(run[i]);
        i += 1;
    }
    out.push_str(&String::from_utf8_lossy(&bytes));
}

/// `urllib.parse.unquote(s)` (UTF-8, errors="replace"): percent sequences are decoded per
/// run of ASCII characters.
fn unquote(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let mut out = String::new();
    let mut run: Vec<u8> = Vec::new();
    for c in s.chars() {
        if c.is_ascii() {
            run.push(c as u8);
        } else {
            unquote_run(&run, &mut out);
            run.clear();
            out.push(c);
        }
    }
    unquote_run(&run, &mut out);
    out
}

/// `'pkg:deb/debian/openssl@3.0.11-1?arch=amd64'` -> `('openssl', '3.0.11-1')`.
fn purl(r: &str) -> (String, String) {
    let Some(body) = r.strip_prefix("pkg:") else {
        return (String::new(), String::new());
    };
    let body = body.split('?').next().unwrap_or("");
    let body = body.split('#').next().unwrap_or("");
    let (path, ver) = match body.split_once('@') {
        Some((p, v)) => (p, v),
        None => (body, ""),
    };
    let name = path.rsplit('/').next().unwrap_or("");
    (
        head_chars(&unquote(name), 255),
        head_chars(&unquote(ver), 255),
    )
}

/// `_LINK.findall(text)`: `\((\w+:[^)\s]+)\)`.
fn link_matches(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] != '(' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < c.len() && is_word(c[j]) {
            j += 1;
        }
        if j > i + 1 && j < c.len() && c[j] == ':' {
            let start = i + 1;
            let mut k = j + 1;
            while k < c.len() && c[k] != ')' && !is_space(c[k]) {
                k += 1;
            }
            if k > j + 1 && k < c.len() && c[k] == ')' {
                out.push(c[start..k].iter().collect());
                i = k + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// `_SPLIT.split(text)`: runs of whitespace, `;`, `,` and `|`.
fn split_refs(text: &str) -> Vec<&str> {
    text.split(|c: char| is_space(c) || matches!(c, ';' | ',' | '|'))
        .collect()
}

// ============================================================================
// generic: CSV, CycloneDX VEX, SARIF
// ============================================================================

pub mod generic {
    use super::*;

    pub const MAX_RECORDS: usize = 500_000;

    const CSV_COLS: [(&str, &[&str]); 12] = [
        ("host_id", &["host_id", "hostid", "asset_id"]),
        ("hostname", &["host", "hostname", "host_name", "asset", "name"]),
        ("fqdn", &["fqdn", "dns", "dns_name"]),
        ("ip", &["ip", "ip_address", "ipaddress", "address"]),
        (
            "cve",
            &["cve", "cve_id", "cveid", "vulnerability", "vulnerability_id", "vuln_id"],
        ),
        ("package", &["package", "pkg", "package_name", "component"]),
        ("installed_version", &["installed_version", "version", "installed"]),
        (
            "fixed_version",
            &["fixed_version", "fixed", "fixed_in", "fix_version"],
        ),
        ("severity", &["severity", "risk", "level"]),
        ("cvss", &["cvss", "cvss_score", "cvss3", "cvss_v3", "score"]),
        ("summary", &["summary", "title", "description"]),
        (
            "references",
            &["references", "refs", "reference", "url", "urls", "link"],
        ),
    ];

    const NOT_A_FINDING: [&str; 4] = [
        "not_affected",
        "false_positive",
        "resolved",
        "resolved_with_pedigree",
    ];

    /// `Imports CSV, CycloneDX VEX JSON or SARIF results from any scanner.`
    pub struct GenericScanner;

    impl Scanner for GenericScanner {
        fn name(&self) -> &'static str {
            "generic"
        }
        fn formats(&self) -> &'static [&'static str] {
            &["csv", "cyclonedx-vex", "sarif"]
        }
        fn meta(&self) -> PluginMeta {
            PluginMeta {
                name: "generic",
                module: "app.plugins.scanners.generic",
                class: "GenericScanner",
                doc: "Imports CSV, CycloneDX VEX JSON or SARIF results from any scanner.",
            }
        }
        fn parse(&self, path: &Path) -> RecordIter {
            Box::new(GenericIter {
                path: path.to_path_buf(),
                st: GenState::Start,
            })
        }
    }

    enum GenState {
        Start,
        Csv(Box<CsvState>),
        Buf(std::vec::IntoIter<ScanRecord>),
        Done,
    }

    struct GenericIter {
        path: PathBuf,
        st: GenState,
    }

    impl Iterator for GenericIter {
        type Item = Result<ScanRecord, ScanFail>;

        fn next(&mut self) -> Option<Self::Item> {
            loop {
                match &mut self.st {
                    GenState::Start => {
                        let head = match sniff(&self.path, 4096) {
                            Ok(h) => h,
                            Err(e) => {
                                self.st = GenState::Done;
                                return Some(Err(e));
                            }
                        };
                        if head.starts_with('{') {
                            match json(&self.path) {
                                Ok(v) => self.st = GenState::Buf(v.into_iter()),
                                Err(e) => {
                                    self.st = GenState::Done;
                                    return Some(Err(e));
                                }
                            }
                        } else if !head.is_empty() {
                            match CsvState::open(&self.path) {
                                Ok(c) => self.st = GenState::Csv(Box::new(c)),
                                Err(e) => {
                                    self.st = GenState::Done;
                                    return Some(Err(e));
                                }
                            }
                        } else {
                            self.st = GenState::Done;
                            return Some(Err(ScanFail::parse("empty file")));
                        }
                    }
                    GenState::Csv(c) => match c.next_record() {
                        Ok(Some(r)) => return Some(Ok(r)),
                        Ok(None) => {
                            self.st = GenState::Done;
                            return None;
                        }
                        Err(e) => {
                            self.st = GenState::Done;
                            return Some(Err(e));
                        }
                    },
                    GenState::Buf(it) => return it.next().map(Ok),
                    GenState::Done => return None,
                }
            }
        }
    }

    // ---- CSV ----------------------------------------------------------------

    struct CsvState {
        reader: CsvReader,
        ix: HashMap<&'static str, usize>,
        n: usize,
        lineno: usize,
    }

    fn csv_fail(e: CsvErr) -> ScanFail {
        match e {
            CsvErr::Csv(m) => ScanFail::parse(format!("malformed CSV: {m}")),
            CsvErr::Decode => ScanFail::parse("CSV is not valid UTF-8"),
            CsvErr::Fail(f) => f,
        }
    }

    impl CsvState {
        fn open(path: &Path) -> R<Self> {
            let fp = open_text(path).map_err(|e| io_fail(&e))?;
            let mut reader = CsvReader::new(fp);
            let header = reader.next_row().map_err(csv_fail)?;
            let header = match header {
                Some(h) if !h.is_empty() => h,
                _ => return Err(ScanFail::parse("CSV has no header row")),
            };
            let norm: Vec<String> = header
                .iter()
                .map(|h| py_strip(h).to_lowercase().replace([' ', '-'], "_"))
                .collect();
            let mut ix: HashMap<&'static str, usize> = HashMap::new();
            for (field, aliases) in CSV_COLS {
                for a in aliases {
                    if let Some(i) = norm.iter().position(|n| n == a) {
                        ix.entry(field).or_insert(i);
                    }
                }
            }
            if !ix.contains_key("cve") {
                return Err(ScanFail::parse(
                    "CSV header needs a 'cve' column (cve, cve_id or vulnerability)",
                ));
            }
            Ok(CsvState {
                reader,
                ix,
                n: 0,
                lineno: 1,
            })
        }

        fn next_record(&mut self) -> R<Option<ScanRecord>> {
            loop {
                let Some(row) = self.reader.next_row().map_err(csv_fail)? else {
                    return Ok(None);
                };
                self.lineno += 1;
                let lineno = self.lineno;
                if row.is_empty() || py_strip(&row.concat()).is_empty() {
                    continue;
                }
                self.n += 1;
                if self.n > MAX_RECORDS {
                    return Err(ScanFail::parse(format!("more than {MAX_RECORDS} rows")));
                }
                let col = |field: &str| -> String {
                    match self.ix.get(field) {
                        Some(&i) if i < row.len() => py_strip(&row[i]).to_string(),
                        _ => String::new(),
                    }
                };
                let c = col("cve");
                let Some(cve) = cve_str(&c) else {
                    return Err(ScanFail::parse(format!(
                        "line {lineno}: '{}' is not a CVE id",
                        head_chars(&c, 40)
                    )));
                };
                let raw_cvss = col("cvss");
                let cvss = if raw_cvss.is_empty() {
                    None
                } else {
                    crate::risk::py_float_str(&raw_cvss).and_then(clean_cvss)
                };
                if !raw_cvss.is_empty() && cvss.is_none() {
                    return Err(ScanFail::parse(format!(
                        "line {lineno}: cvss '{}' is not a number 0-10",
                        head_chars(&raw_cvss, 20)
                    )));
                }
                let refs = col("references");
                return Ok(Some(ScanRecord {
                    host: HostRef {
                        host_id: head_chars(&col("host_id"), 36),
                        hostname: head_chars(&col("hostname"), 255),
                        fqdn: head_chars(&col("fqdn"), 255),
                        ip: head_chars(&col("ip"), 64),
                    },
                    cve_id: cve,
                    package: head_chars(&col("package"), 255),
                    installed_version: head_chars(&col("installed_version"), 255),
                    fixed_version: nonempty(head_chars(&col("fixed_version"), 255)),
                    severity: head_chars(&col("severity"), 32),
                    cvss,
                    summary: nonempty(head_chars(&col("summary"), 1000)),
                    references: safe_urls(split_refs(&refs).into_iter().map(Some)),
                }));
            }
        }
    }

    // ---- JSON: CycloneDX or SARIF ---------------------------------------------

    fn host_from_props(props: &Value) -> R<HostRef> {
        let mut h = HostRef::default();
        for p in iter_or(props)? {
            let Value::Object(m) = p.as_ref() else {
                continue;
            };
            let name = {
                let nm = dg(m, "name");
                let t = if truthy(nm) { py_str(nm) } else { String::new() };
                t.to_lowercase()
            };
            let n = name.rsplit(':').next().unwrap_or("");
            let v = clip(dg(m, "value"), 255);
            if (n == "host_id" || n == "hostid") && h.host_id.is_empty() {
                h.host_id = head_chars(&v, 36);
            } else if (n == "hostname" || n == "host") && h.hostname.is_empty() {
                h.hostname = v;
            } else if n == "fqdn" && h.fqdn.is_empty() {
                h.fqdn = v;
            } else if (n == "ip" || n == "ip_address") && h.ip.is_empty() {
                h.ip = head_chars(&v, 64);
            }
        }
        Ok(h)
    }

    fn component(c: &Value, out: &mut HashMap<String, (String, String)>) -> R<()> {
        let Value::Object(m) = c else {
            return Ok(());
        };
        let r = or_(&[dg(m, "bom-ref"), dg(m, "purl"), &s("")]);
        let r = if truthy(r) { py_str(r) } else { String::new() };
        if !r.is_empty() {
            out.insert(r, (clip(dg(m, "name"), 255), clip(dg(m, "version"), 255)));
        }
        for sub in iter_or(dg(m, "components"))? {
            component(sub.as_ref(), out)?;
        }
        Ok(())
    }

    struct CdxVuln {
        cves: Vec<String>,
        state: String,
        affects: Vec<String>,
        severity: String,
        cvss: Option<f64>,
        summary: Option<String>,
        refs: Vec<String>,
    }

    fn cdx_vuln(v: &Map<String, Value>) -> R<CdxVuln> {
        let mut cands: Vec<Value> = vec![dg(v, "id").clone()];
        for r in iter_or(dg(v, "references"))? {
            if let Value::Object(rm) = r.as_ref() {
                cands.push(dg(rm, "id").clone());
            }
        }
        let mut cves: Vec<String> = Vec::new();
        for cand in &cands {
            if let Some(c) = cve_value(cand) {
                if !cves.contains(&c) {
                    cves.push(c);
                }
            }
        }
        let mut cvss: Option<f64> = None;
        let mut severity = String::new();
        for r in iter_or(dg(v, "ratings"))? {
            let Value::Object(rm) = r.as_ref() else {
                continue;
            };
            let sc = cvss_of(dg(rm, "score"))?;
            let method = {
                let m = dg(rm, "method");
                if truthy(m) { py_str(m) } else { String::new() }
            };
            if let Some(sc) = sc {
                if method.to_uppercase().starts_with("CVSS") && cvss.is_none_or(|c| sc > c) {
                    cvss = Some(sc);
                }
            }
            if severity.is_empty() && truthy(dg(rm, "severity")) {
                severity = clip(dg(rm, "severity"), 32);
            }
        }
        let mut refs: Vec<Value> = Vec::new();
        refs.push(match dg(v, "source") {
            Value::Object(sm) => dg(sm, "url").clone(),
            _ => Value::Null,
        });
        for a in iter_or(dg(v, "advisories"))? {
            if let Value::Object(am) = a.as_ref() {
                refs.push(dg(am, "url").clone());
            }
        }
        for r in iter_or(dg(v, "references"))? {
            if let Value::Object(rm) = r.as_ref() {
                if let Value::Object(sm) = dg(rm, "source") {
                    refs.push(dg(sm, "url").clone());
                }
            }
        }
        let mut aff = Vec::new();
        for a in iter_or(dg(v, "affects"))? {
            if let Value::Object(am) = a.as_ref() {
                let r = dg(am, "ref");
                aff.push(if truthy(r) { py_str(r) } else { String::new() });
            }
        }
        let state = match dg(v, "analysis") {
            Value::Object(am) => {
                let st = dg(am, "state");
                if truthy(st) { py_str(st) } else { String::new() }
            }
            _ => String::new(),
        }
        .to_lowercase();
        let summary = nonempty(clip(
            or_(&[dg(v, "description"), dg(v, "detail"), &s("")]),
            1000,
        ));
        Ok(CdxVuln {
            cves,
            state,
            affects: aff.into_iter().filter(|a| !a.is_empty()).collect(),
            severity,
            cvss,
            summary,
            refs: safe_urls_json(refs.iter()),
        })
    }

    struct Compact {
        rule: String,
        cves: Vec<String>,
        package: String,
        installed: String,
        fixed: Option<String>,
        severity: String,
        cvss: Option<f64>,
        summary: Option<String>,
        refs: Vec<Value>,
    }

    fn sarif_compact(r: &Map<String, Value>) -> R<Compact> {
        let empty = Map::new();
        let props = match dg(r, "properties") {
            Value::Object(m) => m,
            _ => &empty,
        };
        let msg_v = match dg(r, "message") {
            Value::Object(mm) => dg(mm, "text"),
            _ => &NULL,
        };
        let msg = if truthy(msg_v) { py_str(msg_v) } else { String::new() };
        let mut kv: HashMap<String, String> = HashMap::new();
        for line in crate::pystr::splitlines(&msg) {
            if let Some((k, v)) = line.split_once(':') {
                kv.insert(py_strip(k).to_lowercase(), py_strip(v).to_string());
            }
        }
        let kvv = |k: &str| kv.get(k).map_or(Value::Null, |v| s(v));
        let rid = or_(&[dg(r, "ruleId"), &NULL]);
        let rule_v;
        let rule = if truthy(rid) {
            rid
        } else {
            rule_v = oget(dg(r, "rule"), "id")?.clone();
            &rule_v
        };
        let rule = if truthy(rule) { py_str(rule) } else { String::new() };
        let mut cves: Vec<String> = [
            cve_str(&rule),
            cve_value(dg(props, "cve")),
            cve_value(&kvv("vulnerability")),
        ]
        .into_iter()
        .flatten()
        .collect();
        if cves.is_empty() {
            cves = find_cves(&msg).into_iter().take(5).collect();
        }
        let pkg_v = {
            let kp = kvv("package");
            or_(&[
                dg(props, "package"),
                dg(props, "pkgName"),
                dg(props, "PkgName"),
                &kp,
                &s(""),
            ])
            .clone()
        };
        let mut uri = Value::String(String::new());
        for loc in iter_or(dg(r, "locations"))? {
            let hit = loc
                .as_object()
                .and_then(|l| l.get("physicalLocation"))
                .and_then(Value::as_object)
                .and_then(|p| p.get("artifactLocation"))
                .and_then(Value::as_object)
                .and_then(|a| a.get("uri"));
            if let Some(u) = hit {
                uri = u.clone();
                break;
            }
        }
        let (pname, pver) = purl(&if truthy(&uri) { py_str(&uri) } else { String::new() });
        let package = clip(
            if truthy(&pkg_v) { &pkg_v } else { &s(&pname) },
            255,
        );
        let installed = {
            let k = kvv("installed version");
            let pv = s(&pver);
            clip(
                or_(&[
                    dg(props, "installedVersion"),
                    dg(props, "installed_version"),
                    &k,
                    &pv,
                ]),
                255,
            )
        };
        let fixed = {
            let k = kvv("fixed version");
            nonempty(clip(
                or_(&[dg(props, "fixedVersion"), dg(props, "fixed_version"), &k]),
                255,
            ))
        };
        let severity = {
            let k = kvv("severity");
            clip(
                or_(&[dg(props, "severity"), &k, dg(r, "level"), &s("")]),
                32,
            )
        };
        let cvss = if dg(props, "cvss").is_null() {
            None
        } else {
            cvss_of(dg(props, "cvss"))?
        };
        let summary = nonempty(clip(or_(&[dg(props, "summary"), &s("")]), 1000));
        let mut refs: Vec<Value> = vec![kvv("link")];
        refs.extend(link_matches(&msg).into_iter().map(Value::String));
        for x in iter_or(dg(props, "references"))? {
            refs.push(x.into_owned());
        }
        let mut seen: Vec<String> = Vec::new();
        for c in cves {
            if !seen.contains(&c) {
                seen.push(c);
            }
        }
        Ok(Compact {
            rule,
            cves: seen,
            package,
            installed,
            fixed,
            severity,
            cvss,
            summary,
            refs,
        })
    }

    fn sarif_run(lz: &mut Lazy) -> LR<Vec<ScanRecord>> {
        if lz.peek()? != Some('{') {
            lz.skip()?;
            return Ok(Vec::new());
        }
        let mut rules: HashMap<String, Value> = HashMap::new();
        let mut host = HostRef::default();
        let mut results: Vec<Compact> = Vec::new();
        let mut m = Members::default();
        while let Some(key) = lz.next_key(&mut m)? {
            match key.as_str() {
                "tool" => {
                    let tool = lz.value()?;
                    let driver = if truthy(&tool) {
                        match &tool {
                            Value::Object(tm) => or_(&[dg(tm, "driver"), &Value::Object(Map::new())]).clone(),
                            _ => Value::Object(Map::new()),
                        }
                    } else {
                        Value::Object(Map::new())
                    };
                    for r in iter_or(get(&driver, "rules")?)? {
                        if let Value::Object(rm) = r.as_ref() {
                            if truthy(dg(rm, "id")) {
                                rules.insert(py_str(dg(rm, "id")), r.into_owned());
                            }
                        }
                    }
                }
                "invocations" => {
                    let v = lz.value()?;
                    for inv in iter_or(&v).map_err(LzErr::from)? {
                        if let Value::Object(im) = inv.as_ref() {
                            if truthy(dg(im, "machine")) && host.hostname.is_empty() {
                                host.hostname = clip(dg(im, "machine"), 255);
                            }
                        }
                    }
                }
                "properties" => {
                    if let Value::Object(pm) = lz.value()? {
                        if host.host_id.is_empty() {
                            host.host_id = clip(dg(&pm, "host_id"), 36);
                        }
                        if host.hostname.is_empty() {
                            host.hostname = clip(or_(&[dg(&pm, "hostname"), dg(&pm, "host")]), 255);
                        }
                        if host.fqdn.is_empty() {
                            host.fqdn = clip(dg(&pm, "fqdn"), 255);
                        }
                        if host.ip.is_empty() {
                            host.ip = clip(dg(&pm, "ip"), 64);
                        }
                    }
                }
                "results" => {
                    if lz.peek()? != Some('[') {
                        lz.skip()?;
                        continue;
                    }
                    let mut it = Items::default();
                    while lz.next_item(&mut it)? {
                        if let Value::Object(rm) = lz.value()? {
                            results.push(sarif_compact(&rm)?);
                        }
                    }
                }
                _ => lz.skip()?,
            }
        }
        let mut out = Vec::new();
        for r in results {
            let rule = rules.get(&r.rule).cloned().unwrap_or(Value::Null);
            let rule = if truthy(&rule) { rule } else { Value::Object(Map::new()) };
            let rprops = get(&rule, "properties")?;
            let rprops = if truthy(rprops) {
                rprops.clone()
            } else {
                Value::Object(Map::new())
            };
            let cves: Vec<String> = if !r.cves.is_empty() {
                r.cves.clone()
            } else {
                let by_id: Vec<String> = cve_value(get(&rule, "id")?).into_iter().collect();
                if !by_id.is_empty() {
                    by_id
                } else {
                    let mut v = Vec::new();
                    for t in iter_or(get(&rprops, "tags")?)? {
                        if let Some(c) = cve_value(t.as_ref()) {
                            v.push(c);
                        }
                    }
                    v
                }
            };
            if cves.is_empty() {
                continue;
            }
            let cvss = match r.cvss {
                Some(c) => Some(c),
                None => cvss_of(get(&rprops, "security-severity")?)?,
            };
            let desc = get(&rule, "shortDescription")?;
            let desc = if truthy(desc) { desc.clone() } else { Value::Object(Map::new()) };
            let summary = r.summary.clone().or_else(|| match &desc {
                Value::Object(dm) => nonempty(clip(dg(dm, "text"), 1000)),
                _ => None,
            });
            let mut refv = r.refs.clone();
            refv.push(get(&rule, "helpUri")?.clone());
            let refs = safe_urls_json(refv.iter());
            for c in cves {
                out.push(ScanRecord {
                    host: host.clone(),
                    cve_id: c,
                    package: r.package.clone(),
                    installed_version: r.installed.clone(),
                    fixed_version: r.fixed.clone(),
                    severity: r.severity.clone(),
                    cvss,
                    summary: summary.clone(),
                    references: refs.clone(),
                });
            }
        }
        Ok(out)
    }

    fn json(path: &Path) -> R<Vec<ScanRecord>> {
        let mut components: HashMap<String, (String, String)> = HashMap::new();
        let mut meta_host = HostRef::default();
        let mut cdx: Vec<CdxVuln> = Vec::new();
        let mut sarif: Vec<ScanRecord> = Vec::new();
        let mut bom_format = String::new();
        let (mut saw_runs, mut saw_vulns) = (false, false);
        let body = || -> LR<()> {
            let fp = open_text(path).map_err(|e| LzErr::Fail(io_fail(&e)))?;
            let mut lz = Lazy::new(fp);
            let mut m = Members::default();
            while let Some(key) = lz.next_key(&mut m)? {
                match key.as_str() {
                    "bomFormat" => bom_format = py_str(&lz.value()?),
                    "metadata" => {
                        let v = lz.value()?;
                        let meta = if truthy(&v) { v } else { Value::Object(Map::new()) };
                        if let Value::Object(mm) = &meta {
                            meta_host = host_from_props(dg(mm, "properties"))?;
                            let comp = dg(mm, "component");
                            let comp = if truthy(comp) { comp.clone() } else { Value::Object(Map::new()) };
                            if meta_host.hostname.is_empty() && meta_host.host_id.is_empty() {
                                if let Value::Object(cm) = &comp {
                                    meta_host.hostname = clip(dg(cm, "name"), 255);
                                }
                            }
                        }
                    }
                    "components" => {
                        if lz.peek()? != Some('[') {
                            lz.skip()?;
                            continue;
                        }
                        let mut it = Items::default();
                        while lz.next_item(&mut it)? {
                            let c = lz.value()?;
                            component(&c, &mut components)?;
                        }
                    }
                    "vulnerabilities" => {
                        saw_vulns = true;
                        if lz.peek()? != Some('[') {
                            lz.skip()?;
                            continue;
                        }
                        let mut it = Items::default();
                        while lz.next_item(&mut it)? {
                            if let Value::Object(vm) = lz.value()? {
                                cdx.push(cdx_vuln(&vm)?);
                                if cdx.len() > MAX_RECORDS {
                                    return Err(LzErr::Fail(ScanFail::parse(format!(
                                        "more than {MAX_RECORDS} vulnerabilities"
                                    ))));
                                }
                            }
                        }
                    }
                    "runs" => {
                        saw_runs = true;
                        if lz.peek()? != Some('[') {
                            lz.skip()?;
                            continue;
                        }
                        let mut it = Items::default();
                        while lz.next_item(&mut it)? {
                            sarif.extend(sarif_run(&mut lz)?);
                            if sarif.len() > MAX_RECORDS {
                                return Err(LzErr::Fail(ScanFail::parse(format!(
                                    "more than {MAX_RECORDS} results"
                                ))));
                            }
                        }
                    }
                    _ => lz.skip()?,
                }
            }
            Ok(())
        };
        body().map_err(|e| lz_fail(e, "invalid JSON", "file is not valid UTF-8"))?;
        if saw_runs {
            return Ok(sarif);
        }
        if !(saw_vulns || bom_format.to_lowercase() == "cyclonedx") {
            return Err(ScanFail::parse(
                "JSON is neither CycloneDX (bomFormat / vulnerabilities) nor SARIF (runs)",
            ));
        }
        let mut out = Vec::new();
        for v in cdx {
            if NOT_A_FINDING.contains(&v.state.as_str()) {
                continue;
            }
            let refs_aff: Vec<String> = if v.affects.is_empty() {
                vec![String::new()]
            } else {
                v.affects.clone()
            };
            let targets: Vec<(String, String)> = refs_aff
                .iter()
                .map(|r| components.get(r).cloned().unwrap_or_else(|| purl(r)))
                .collect();
            for c in &v.cves {
                for (name, ver) in &targets {
                    out.push(ScanRecord {
                        host: meta_host.clone(),
                        cve_id: c.clone(),
                        package: name.clone(),
                        installed_version: ver.clone(),
                        fixed_version: None,
                        severity: v.severity.clone(),
                        cvss: v.cvss,
                        summary: v.summary.clone(),
                        references: v.refs.clone(),
                    });
                }
            }
        }
        Ok(out)
    }

    #[allow(dead_code)]
    pub(super) fn unused(_: &str) -> Cow<'static, str> {
        Cow::Borrowed("")
    }
}

// ============================================================================
// vuls
// ============================================================================

pub mod vuls {
    use super::*;

    pub const MAX_CVES: usize = 200_000;

    /// `Imports a Vuls JSON scan report (scannedCves, affectedPackages, cveContents).`
    pub struct VulsScanner;

    impl Scanner for VulsScanner {
        fn name(&self) -> &'static str {
            "vuls"
        }
        fn formats(&self) -> &'static [&'static str] {
            &["vuls-json"]
        }
        fn meta(&self) -> PluginMeta {
            PluginMeta {
                name: "vuls",
                module: "app.plugins.scanners.vuls",
                class: "VulsScanner",
                doc: "Imports a Vuls JSON scan report (scannedCves, affectedPackages, cveContents).",
            }
        }
        fn parse(&self, path: &Path) -> RecordIter {
            let path = path.to_path_buf();
            Eager::boxed(move || parse_file(&path))
        }
    }

    /// `_contents`: `cveContents` entries, "nvd" first.
    fn contents(cc: &Value) -> Vec<&Map<String, Value>> {
        let mut out = Vec::new();
        let Value::Object(m) = cc else {
            return out;
        };
        let mut keys: Vec<&String> = m.keys().collect();
        keys.sort_by(|a, b| (a.as_str() != "nvd", a.as_str()).cmp(&(b.as_str() != "nvd", b.as_str())));
        for k in keys {
            let val = &m[k];
            let items: Vec<&Value> = match val {
                Value::Array(a) => a.iter().collect(),
                other => vec![other],
            };
            for c in items {
                if let Value::Object(cm) = c {
                    out.push(cm);
                }
            }
        }
        out
    }

    type Row = (String, String, Option<String>, String, Option<f64>, Option<String>, Vec<String>);

    fn compact(cve_id: &str, body: &Map<String, Value>) -> R<Vec<Row>> {
        let mut cvss: Option<f64> = None;
        let mut severity = String::new();
        let mut summary: Option<String> = None;
        let mut refs: Vec<Value> = Vec::new();
        for c in contents(dg(body, "cveContents")) {
            for key in ["cvss3Score", "cvss2Score"] {
                if let Some(v) = cvss_of(dg(c, key))? {
                    if v != 0.0 && cvss.is_none_or(|x| v > x) {
                        cvss = Some(v);
                    }
                }
            }
            if severity.is_empty() {
                severity = clip(or_(&[dg(c, "cvss3Severity"), dg(c, "cvss2Severity"), &s("")]), 32);
            }
            if summary.is_none() && truthy(or_(&[dg(c, "summary"), dg(c, "title")])) {
                summary = Some(clip(or_(&[dg(c, "summary"), dg(c, "title")]), 1000));
            }
            refs.push(dg(c, "sourceLink").clone());
            for r in iter_or(dg(c, "references"))? {
                if let Value::Object(rm) = r.as_ref() {
                    refs.push(dg(rm, "link").clone());
                }
            }
        }
        let refs = safe_urls_json(refs.iter());
        let mut pkgs: Vec<(String, Option<String>)> = Vec::new();
        for p in iter_or(dg(body, "affectedPackages"))? {
            let Value::Object(pm) = p.as_ref() else {
                continue;
            };
            if !truthy(dg(pm, "name")) {
                continue;
            }
            let fixed = if truthy(dg(pm, "notFixedYet")) {
                None
            } else {
                nonempty(clip(dg(pm, "fixedIn"), 255))
            };
            pkgs.push((clip(dg(pm, "name"), 255), fixed));
        }
        if pkgs.is_empty() {
            pkgs.push((String::new(), None));
        }
        Ok(pkgs
            .into_iter()
            .map(|(name, fixed)| {
                (
                    cve_id.to_string(),
                    name,
                    fixed,
                    severity.clone(),
                    cvss,
                    summary.clone(),
                    refs.clone(),
                )
            })
            .collect())
    }

    /// `p.get("epoch") not in (None, "", "0", 0)`.
    fn epoch_set(v: &Value) -> bool {
        match v {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::String(t) => !(t.is_empty() || t == "0"),
            Value::Number(n) => n.to_string().parse::<f64>().map_or(true, |f| f != 0.0),
            _ => true,
        }
    }

    fn parse_file(path: &Path) -> R<Vec<ScanRecord>> {
        if !sniff(path, 4096)?.starts_with('{') {
            return Err(ScanFail::parse(
                "not a Vuls JSON report (expected a JSON object)",
            ));
        }
        let mut server = String::new();
        let mut ips: Vec<String> = Vec::new();
        let mut packages: HashMap<String, String> = HashMap::new();
        let mut rows: Vec<Row> = Vec::new();
        let mut seen_cves = false;
        let mut body = || -> LR<()> {
            let fp = open_text(path).map_err(|e| LzErr::Fail(io_fail(&e)))?;
            let mut lz = Lazy::new(fp);
            let mut m = Members::default();
            while let Some(key) = lz.next_key(&mut m)? {
                match key.as_str() {
                    "serverName" => server = clip(&lz.value()?, 255),
                    "ipv4Addrs" | "ipv6Addrs" => {
                        let v = lz.value()?;
                        for x in iter_or(&v)? {
                            if let Value::String(t) = x.as_ref() {
                                ips.push(clip_str(t, 64));
                            }
                        }
                    }
                    "scannedCves" => {
                        seen_cves = true;
                        if lz.peek()? == Some('n') {
                            lz.value()?;
                            continue;
                        }
                        let mut n = 0usize;
                        let mut mm = Members::default();
                        while let Some(cid) = lz.next_key(&mut mm)? {
                            let bodyv = lz.value()?;
                            n += 1;
                            if n > MAX_CVES {
                                return Err(LzErr::Fail(ScanFail::parse(format!(
                                    "report lists more than {MAX_CVES} CVEs"
                                ))));
                            }
                            let c = match cve_str(&cid) {
                                Some(c) => Some(c),
                                None => cve_value(oget(&bodyv, "cveID")?),
                            };
                            if let (Some(c), Value::Object(bm)) = (c, &bodyv) {
                                rows.extend(compact(&c, bm)?);
                            }
                        }
                    }
                    "packages" => {
                        if lz.peek()? != Some('{') {
                            lz.skip()?;
                            continue;
                        }
                        let mut mm = Members::default();
                        while let Some(pname) = lz.next_key(&mut mm)? {
                            let p = lz.value()?;
                            if let Value::Object(pm) = &p {
                                let mut ver = clip(dg(pm, "version"), 200);
                                let rel = clip(dg(pm, "release"), 200);
                                let ep = dg(pm, "epoch");
                                if epoch_set(ep) {
                                    ver = format!("{}:{ver}", py_str(ep));
                                }
                                let full = if rel.is_empty() { ver } else { format!("{ver}-{rel}") };
                                packages.insert(clip_str(&pname, 255), full);
                            }
                        }
                    }
                    _ => lz.skip()?,
                }
            }
            Ok(())
        };
        body().map_err(|e| lz_fail(e, "invalid Vuls report", "Vuls report is not valid UTF-8"))?;
        if !seen_cves {
            return Err(ScanFail::parse(
                "not a Vuls report: no 'scannedCves' member",
            ));
        }
        let host = HostRef {
            hostname: server,
            ip: ips
                .iter()
                .find(|i| !i.is_empty() && !i.starts_with("127."))
                .cloned()
                .unwrap_or_default(),
            ..HostRef::default()
        };
        Ok(rows
            .into_iter()
            .map(|(cve_id, name, fixed, severity, cvss, summary, refs)| ScanRecord {
                host: host.clone(),
                cve_id,
                installed_version: packages.get(&name).cloned().unwrap_or_default(),
                package: name,
                fixed_version: fixed,
                severity,
                cvss,
                summary,
                references: refs,
            })
            .collect())
    }
}

// ============================================================================
// native: the built-in matcher (pure part)
// ============================================================================

/// The built-in matcher: a host's installed packages (M1 facts) against the ACTIVE feed
/// snapshot (OSV affected ranges + OVAL patch definitions for its distro).
///
/// It consumes DB rows, so only the decisions are here, as pure functions over plain
/// structs. The DB layer (`scanning.run_native` in Python) must:
///
/// 1. load the host (`posture_hosts`: `distro_id`, `distro_family`, `distro_version`,
///    `pkg_manager`, `hostname`) and its installed packages
///    (`posture_installed_packages`: `name`, `version`, `source`, `source_version`, with
///    NULL `source`/`source_version` replaced by `""`) into [`NativeHost`] / [`Installed`];
/// 2. `scheme = scheme_for(..)?`; `packages = canonical_packages(&installed, scheme)`;
/// 3. for chunks of the sorted package names, select `posture_feed_osv`
///    (`vuln_id, cve_id, ecosystem, package, range_type, introduced, fixed,
///    last_affected, severity, cvss, summary`) where `package IN names` and
///    `ecosystem LIKE` any of [`osv_like_patterns`], and `posture_feed_oval`
///    (`definition_id, cve_id, platform, package, fixed_version, severity, cvss, summary`)
///    where `package IN names` and `platform LIKE` [`oval_like_pattern`], filling
///    [`OsvRow`] / [`OvalRow`] (a SQL NULL is `None`; `range_type` is NOT NULL in the
///    table), and call [`match_host`] once per chunk with the sub-map of `packages`;
/// 4. decide "no data" with [`covered`] over the distinct ecosystems / platforms the
///    `LIKE` patterns select (the Python code limits that query to 50 rows and calls
///    `ecosystem_matches` / `oval_platform_matches` on each).
pub mod native {
    use super::*;

    /// `Built-in matcher: installed packages vs the active OSV/OVAL feed snapshot.`
    pub struct NativeScanner;

    impl Scanner for NativeScanner {
        fn name(&self) -> &'static str {
            "native"
        }
        fn kind(&self) -> &'static str {
            "builtin"
        }
        fn accepts_upload(&self) -> bool {
            false
        }
        fn meta(&self) -> PluginMeta {
            PluginMeta {
                name: "native",
                module: "app.plugins.scanners.native",
                class: "NativeScanner",
                doc: "Built-in matcher: installed packages vs the active OSV/OVAL feed snapshot.",
            }
        }
    }

    /// The `host` dict handed to `NativeScanner.match`.
    #[derive(Debug, Clone, Default)]
    pub struct NativeHost {
        pub host_id: String,
        pub hostname: String,
        pub distro_id: String,
        pub distro_family: String,
        pub distro_version: String,
        pub pkg_manager: String,
    }

    /// One installed-package row (`host_packages`).
    #[derive(Debug, Clone, Default)]
    pub struct Installed {
        pub name: String,
        pub version: String,
        pub source: String,
        pub source_version: String,
    }

    /// One `posture_feed_osv` row.
    #[derive(Debug, Clone, Default)]
    pub struct OsvRow {
        pub vuln_id: String,
        pub cve_id: Option<String>,
        pub ecosystem: Option<String>,
        pub package: Option<String>,
        pub range_type: Option<String>,
        pub introduced: Option<String>,
        pub fixed: Option<String>,
        pub last_affected: Option<String>,
        pub severity: Option<String>,
        pub cvss: Option<f64>,
        pub summary: Option<String>,
    }

    /// One `posture_feed_oval` row.
    #[derive(Debug, Clone, Default)]
    pub struct OvalRow {
        pub definition_id: String,
        pub cve_id: Option<String>,
        pub platform: Option<String>,
        pub package: Option<String>,
        pub fixed_version: Option<String>,
        pub severity: Option<String>,
        pub cvss: Option<f64>,
        pub summary: Option<String>,
    }

    pub const RHEL_CLONES: [&str; 8] = [
        "rhel",
        "centos",
        "ol",
        "oracle",
        "redhat",
        "scientific",
        "eurolinux",
        "virtuozzo",
    ];

    /// `scheme_for`: "deb", "rpm" or None (unsupported distribution).
    pub fn scheme_for(distro_family: &str, pkg_manager: &str) -> Option<&'static str> {
        if distro_family == "debian" || pkg_manager == "dpkg" {
            return Some("deb");
        }
        if distro_family == "rhel" || pkg_manager == "rpm" {
            return Some("rpm");
        }
        None
    }

    /// `_major`: everything before the first dot.
    fn major(version: &str) -> &str {
        version.split('.').next().unwrap_or("")
    }

    /// SQL LIKE patterns that narrow the OSV rows fetched for a host (a superset;
    /// [`ecosystem_matches`] makes the exact decision).
    pub fn osv_like_patterns(distro_id: &str, distro_family: &str, distro_version: &str) -> Vec<String> {
        let did = distro_id.to_lowercase();
        let major = major(distro_version);
        if major.is_empty() {
            return Vec::new();
        }
        if did == "ubuntu" {
            return vec![format!("Ubuntu:{distro_version}%")];
        }
        if did == "rocky" {
            return vec![format!("Rocky Linux:{major}%")];
        }
        if did == "almalinux" {
            return vec![format!("AlmaLinux:{major}%")];
        }
        if distro_family == "debian" {
            return vec![format!("Debian:{major}%")];
        }
        if distro_family == "rhel" {
            return vec![format!("Red Hat:%enterprise_linux:{major}%")];
        }
        Vec::new()
    }

    /// SQL LIKE pattern for the OVAL platform column.
    pub fn oval_like_pattern(distro_id: &str, distro_family: &str, distro_version: &str) -> Option<String> {
        let did = distro_id.to_lowercase();
        let major = major(distro_version);
        if major.is_empty() {
            return None;
        }
        if did == "ubuntu" {
            return Some(format!("%Ubuntu {distro_version}%"));
        }
        if distro_family == "debian" {
            return Some(format!("%Debian GNU/Linux {major}%"));
        }
        if distro_family == "rhel" {
            return Some(format!("%Red Hat Enterprise Linux {major}%"));
        }
        None
    }

    fn is_dec(c: char) -> bool {
        crate::vercmp::decimal_value(c).is_some()
    }

    /// OSV ecosystem string vs the host's distro release.
    pub fn ecosystem_matches(eco: &str, distro_id: &str, distro_family: &str, distro_version: &str) -> bool {
        let did = distro_id.to_lowercase();
        let major = major(distro_version);
        let parts: Vec<&str> = eco.split(':').collect();
        let first_major = |p: &[&str]| p.len() > 1 && p[1].split('.').next() == Some(major);
        if did == "ubuntu" {
            return parts[0] == "Ubuntu"
                && parts[1..].contains(&distro_version)
                && !parts.contains(&"Pro");
        }
        if did == "debian" || (distro_family == "debian" && did != "ubuntu") {
            return parts[0] == "Debian" && first_major(&parts);
        }
        if did == "rocky" {
            return parts[0] == "Rocky Linux" && first_major(&parts);
        }
        if did == "almalinux" {
            return parts[0] == "AlmaLinux" && first_major(&parts);
        }
        if distro_family == "rhel" {
            if parts[0] != "Red Hat" {
                return false;
            }
            // re.search(rf"enterprise_linux:{major}(?:\D|$)", eco)
            let needle = format!("enterprise_linux:{major}");
            let mut from = 0;
            while let Some(p) = eco[from..].find(&needle) {
                let at = from + p + needle.len();
                match eco[at..].chars().next() {
                    None => return true,
                    Some(c) if !is_dec(c) => return true,
                    Some(_) => {}
                }
                from += p + eco[from + p..].chars().next().map_or(1, char::len_utf8);
            }
            return false;
        }
        false
    }

    /// `re.search(rf"\b{prefix}(?!{look})", platform)`: `prefix` literal, boundary before,
    /// next character not a digit (nor a dot when `dot` is set).
    fn platform_search(platform: &str, prefix: &str, dot: bool) -> bool {
        let mut from = 0;
        while let Some(p) = platform[from..].find(prefix) {
            let at = from + p;
            let before_ok = platform[..at].chars().next_back().is_none_or(|c| !is_word(c));
            let prefix_starts_word = prefix.chars().next().is_some_and(is_word);
            let boundary = prefix_starts_word && before_ok;
            let after = platform[at + prefix.len()..].chars().next();
            let look_ok = !after.is_some_and(|c| is_dec(c) || (dot && c == '.'));
            if boundary && look_ok {
                return true;
            }
            from = at + platform[at..].chars().next().map_or(1, char::len_utf8);
        }
        false
    }

    /// OVAL platform string vs the host's distro release.
    pub fn oval_platform_matches(
        platform: &str,
        distro_id: &str,
        distro_family: &str,
        distro_version: &str,
    ) -> bool {
        let did = distro_id.to_lowercase();
        let major = major(distro_version);
        if platform.is_empty() || major.is_empty() {
            return false;
        }
        if did == "ubuntu" {
            return platform_search(platform, &format!("Ubuntu {distro_version}"), true);
        }
        if distro_family == "debian" {
            return platform_search(platform, &format!("Debian GNU/Linux {major}"), false);
        }
        if distro_family == "rhel" {
            return platform_search(platform, &format!("Red Hat Enterprise Linux {major}"), false);
        }
        false
    }

    /// Installed rows -> `{match name: version}`. Debian: source package and source
    /// version when known. When several rows share a name (multi-arch, several binaries
    /// of one source) the LOWEST version is kept.
    pub fn canonical_packages(installed: &[Installed], scheme: &str) -> HashMap<String, String> {
        let mut out: HashMap<String, String> = HashMap::new();
        for p in installed {
            let (name, ver) = if scheme == "deb" {
                (
                    if p.source.is_empty() { &p.name } else { &p.source },
                    if p.source_version.is_empty() { &p.version } else { &p.source_version },
                )
            } else {
                (&p.name, &p.version)
            };
            if name.is_empty() || ver.is_empty() {
                continue;
            }
            match out.get(name) {
                Some(cur) if crate::vercmp::compare(scheme, ver, cur) >= 0 => {}
                _ => {
                    out.insert(name.clone(), ver.clone());
                }
            }
        }
        out
    }

    /// Debian: binary package name -> source package name (later rows win).
    pub fn binary_to_source(installed: &[Installed]) -> HashMap<String, String> {
        installed
            .iter()
            .filter(|p| !p.name.is_empty() && !p.source.is_empty())
            .map(|p| (p.name.clone(), p.source.clone()))
            .collect()
    }

    struct Found {
        fixed: Option<String>,
        sev: &'static str,
        cvss: Option<f64>,
        summary: Option<String>,
    }

    /// `a or b` for optional strings (Python truthiness: `None` and `""` are false).
    fn or_str(a: Option<String>, b: Option<String>) -> Option<String> {
        if a.as_deref().is_some_and(|x| !x.is_empty()) {
            a
        } else {
            b
        }
    }

    /// `NativeScanner.match`: records for one chunk of packages. `packages` is
    /// [`canonical_packages`] (or the sub-map for the chunk).
    pub fn match_host(
        host: &NativeHost,
        packages: &HashMap<String, String>,
        osv_rows: &[OsvRow],
        oval_rows: &[OvalRow],
    ) -> Vec<ScanRecord> {
        use crate::risk::{normalise_severity, worse};
        use crate::vercmp::{compare, in_range};
        let Some(scheme) = scheme_for(&host.distro_family, &host.pkg_manager) else {
            return Vec::new();
        };
        let (did, fam, ver) = (&host.distro_id, &host.distro_family, &host.distro_version);
        let mut found: HashMap<(String, String), Found> = HashMap::new();

        let mut add = |vuln: String, pkg: &str, fixed: Option<String>, sev: Option<&str>, cvss: Option<f64>, summary: Option<String>| {
            let nsev = normalise_severity(sev, cvss);
            match found.get_mut(&(vuln.clone(), pkg.to_string())) {
                None => {
                    found.insert(
                        (vuln, pkg.to_string()),
                        Found { fixed, sev: nsev, cvss, summary },
                    );
                }
                Some(cur) => {
                    if let Some(f) = fixed.as_deref().filter(|f| !f.is_empty()) {
                        if cur.fixed.as_deref().is_none_or(str::is_empty)
                            || compare(scheme, f, cur.fixed.as_deref().unwrap_or("")) > 0
                        {
                            cur.fixed = fixed.clone();
                        }
                    }
                    cur.sev = worse(cur.sev, nsev);
                    if let Some(c) = cvss {
                        if cur.cvss.is_none_or(|x| c > x) {
                            cur.cvss = Some(c);
                        }
                    }
                    cur.summary = or_str(cur.summary.take(), summary);
                }
            }
        };

        for r in osv_rows {
            let pkg = r.package.as_deref().unwrap_or("");
            let Some(installed) = packages.get(pkg) else {
                continue;
            };
            if !matches!(r.range_type.as_deref(), Some("ECOSYSTEM" | "")) {
                continue;
            }
            if !ecosystem_matches(r.ecosystem.as_deref().unwrap_or(""), did, fam, ver) {
                continue;
            }
            if in_range(
                scheme,
                installed,
                r.introduced.as_deref(),
                r.fixed.as_deref(),
                r.last_affected.as_deref(),
            ) {
                let id = r
                    .cve_id
                    .as_deref()
                    .filter(|x| !x.is_empty())
                    .unwrap_or(&r.vuln_id);
                add(
                    id.to_string(),
                    pkg,
                    r.fixed.clone(),
                    r.severity.as_deref(),
                    r.cvss,
                    r.summary.clone(),
                );
            }
        }
        for r in oval_rows {
            let pkg = r.package.as_deref().unwrap_or("");
            let installed = packages.get(pkg);
            let fixed = r.fixed_version.as_deref().unwrap_or("");
            let Some(installed) = installed.filter(|_| !fixed.is_empty()) else {
                continue;
            };
            if !oval_platform_matches(r.platform.as_deref().unwrap_or(""), did, fam, ver) {
                continue;
            }
            if compare(scheme, installed, fixed) < 0 {
                let id = r
                    .cve_id
                    .as_deref()
                    .filter(|x| !x.is_empty())
                    .unwrap_or(&r.definition_id);
                add(
                    id.to_string(),
                    pkg,
                    Some(fixed.to_string()),
                    r.severity.as_deref(),
                    r.cvss,
                    r.summary.clone(),
                );
            }
        }

        let mut keys: Vec<&(String, String)> = found.keys().collect();
        keys.sort();
        let host_ref = HostRef {
            host_id: host.host_id.clone(),
            hostname: host.hostname.clone(),
            ..HostRef::default()
        };
        keys.into_iter()
            .filter(|(vuln, _)| !vuln.is_empty())
            .map(|k| {
                let v = &found[k];
                ScanRecord {
                    host: host_ref.clone(),
                    cve_id: head_chars(&k.0, 64),
                    package: k.1.clone(),
                    installed_version: packages[&k.1].clone(),
                    fixed_version: v.fixed.clone(),
                    severity: v.sev.to_string(),
                    cvss: v.cvss,
                    summary: v.summary.clone(),
                    references: Vec::new(),
                }
            })
            .collect()
    }

    /// Does the snapshot hold ANY advisory for this host's distro release? If not,
    /// "nothing matched" means "no data" and nothing may be marked fixed.
    pub fn covered(osv_ecosystems: &[&str], oval_platforms: &[&str], host: &NativeHost) -> bool {
        let (did, fam, ver) = (&host.distro_id, &host.distro_family, &host.distro_version);
        osv_ecosystems.iter().any(|e| ecosystem_matches(e, did, fam, ver))
            || oval_platforms
                .iter()
                .any(|p| oval_platform_matches(p, did, fam, ver))
    }

    /// `feedbundle.oval_criterion`: `(package, fixed version)` of an OVAL criterion comment.
    pub fn oval_criterion(comment: &str) -> Option<(String, String)> {
        static RX: OnceLock<[regex::Regex; 2]> = OnceLock::new();
        let rx = RX.get_or_init(|| {
            [
                regex::Regex::new(r"^(?P<pkg>[A-Za-z0-9][\w.+\-]*)(?: DPKG)? is earlier than (?P<ver>[^\s\x1c-\x1f]+)$").expect("regex"),
                regex::Regex::new(r"^(?P<pkg>[A-Za-z0-9][\w.+\-]*) package in [^\s\x1c-\x1f]+ (?:was vulnerable but )?has been fixed \(note: '(?P<ver>[^']+)'\)").expect("regex"),
            ]
        });
        let text = py_strip(comment);
        rx.iter().find_map(|r| {
            r.captures(text)
                .map(|c| (c["pkg"].to_string(), c["ver"].to_string()))
        })
    }
}


// ============================================================================
// A streaming, expat-compatible XML tokenizer (namespace processing on)
// ============================================================================

/// Just enough of expat for `xml.parsers.expat.ParserCreate(namespace_separator=" ")`
/// with start/end/character-data handlers and the DOCTYPE/entity declaration handlers
/// used to refuse DTDs: well-formedness errors carry expat's message text with its
/// "line L, column C" (1-based line, 0-based character column) suffix.
///
/// KNOWN-DIFF: encodings other than UTF-8, US-ASCII and ISO-8859-1 (and aliases) are
/// not decoded (a declared `windows-1252` is read as ISO-8859-1; any other declared
/// encoding is refused like Python's `LookupError: unknown encoding`); names use the same
/// character classes as expat 2.6 (recorded from CPython 3.12); error positions were
/// compared against CPython over a few hundred malformed documents (see the tests).
pub mod xml {
    use super::*;
    use std::collections::HashSet;
    use std::io::Read;

    /// What stopped the parse.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum XmlFail {
        /// `ExpatError`: `str(exc)`, e.g. `mismatched tag: line 3, column 3`.
        Expat(String),
        /// A handler raised (e.g. `ScanParseError` for a DOCTYPE).
        Handler(ScanFail),
        /// `OSError`/`EOFError` while reading, or an unhandled Python exception.
        Io(ScanFail),
    }

    /// The pyexpat handlers the plugins install.
    pub trait Handler {
        /// `StartElementHandler(name, attrs)`; attribute names are `uri local` when
        /// namespaced.
        fn start(&mut self, name: &str, attrs: &[(String, String)]) -> Result<(), ScanFail>;
        fn end(&mut self, name: &str) -> Result<(), ScanFail>;
        fn chars(&mut self, data: &str);
        /// `StartDoctypeDeclHandler` / `EntityDeclHandler`.
        fn deny_declaration(&mut self) -> Result<(), ScanFail>;
    }

    const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";
    const NS_XMLNS: &str = "http://www.w3.org/2000/xmlns/";
    const CHUNK: usize = 1024 * 1024;

    // --- character classes (recorded from expat 2.6 through CPython) -----------------

    const NMSTRT: &[(u32, u32)] = &[
        (0xc0, 0xd6),
        (0xd8, 0xf6),
        (0xf8, 0x131),
        (0x134, 0x13e),
        (0x141, 0x148),
        (0x14a, 0x17e),
        (0x180, 0x1c3),
        (0x1cd, 0x1f0),
        (0x1f4, 0x1f5),
        (0x1fa, 0x217),
        (0x250, 0x2a8),
        (0x2bb, 0x2c1),
        (0x386, 0x386),
        (0x388, 0x38a),
        (0x38c, 0x38c),
        (0x38e, 0x3a1),
        (0x3a3, 0x3ce),
        (0x3d0, 0x3d6),
        (0x3da, 0x3da),
        (0x3dc, 0x3dc),
        (0x3de, 0x3de),
        (0x3e0, 0x3e0),
        (0x3e2, 0x3f3),
        (0x401, 0x40c),
        (0x40e, 0x44f),
        (0x451, 0x45c),
        (0x45e, 0x481),
        (0x490, 0x4c4),
        (0x4c7, 0x4c8),
        (0x4cb, 0x4cc),
        (0x4d0, 0x4eb),
        (0x4ee, 0x4f5),
        (0x4f8, 0x4f9),
        (0x531, 0x556),
        (0x559, 0x559),
        (0x561, 0x586),
        (0x5d0, 0x5ea),
        (0x5f0, 0x5f2),
        (0x621, 0x63a),
        (0x641, 0x64a),
        (0x671, 0x6b7),
        (0x6ba, 0x6be),
        (0x6c0, 0x6ce),
        (0x6d0, 0x6d3),
        (0x6d5, 0x6d5),
        (0x6e5, 0x6e6),
        (0x905, 0x939),
        (0x93d, 0x93d),
        (0x958, 0x961),
        (0x985, 0x98c),
        (0x98f, 0x990),
        (0x993, 0x9a8),
        (0x9aa, 0x9b0),
        (0x9b2, 0x9b2),
        (0x9b6, 0x9b9),
        (0x9dc, 0x9dd),
        (0x9df, 0x9e1),
        (0x9f0, 0x9f1),
        (0xa05, 0xa0a),
        (0xa0f, 0xa10),
        (0xa13, 0xa28),
        (0xa2a, 0xa30),
        (0xa32, 0xa33),
        (0xa35, 0xa36),
        (0xa38, 0xa39),
        (0xa59, 0xa5c),
        (0xa5e, 0xa5e),
        (0xa72, 0xa74),
        (0xa85, 0xa8b),
        (0xa8d, 0xa8d),
        (0xa8f, 0xa91),
        (0xa93, 0xaa8),
        (0xaaa, 0xab0),
        (0xab2, 0xab3),
        (0xab5, 0xab9),
        (0xabd, 0xabd),
        (0xae0, 0xae0),
        (0xb05, 0xb0c),
        (0xb0f, 0xb10),
        (0xb13, 0xb28),
        (0xb2a, 0xb30),
        (0xb32, 0xb33),
        (0xb36, 0xb39),
        (0xb3d, 0xb3d),
        (0xb5c, 0xb5d),
        (0xb5f, 0xb61),
        (0xb85, 0xb8a),
        (0xb8e, 0xb90),
        (0xb92, 0xb95),
        (0xb99, 0xb9a),
        (0xb9c, 0xb9c),
        (0xb9e, 0xb9f),
        (0xba3, 0xba4),
        (0xba8, 0xbaa),
        (0xbae, 0xbb5),
        (0xbb7, 0xbb9),
        (0xc05, 0xc0c),
        (0xc0e, 0xc10),
        (0xc12, 0xc28),
        (0xc2a, 0xc33),
        (0xc35, 0xc39),
        (0xc60, 0xc61),
        (0xc85, 0xc8c),
        (0xc8e, 0xc90),
        (0xc92, 0xca8),
        (0xcaa, 0xcb3),
        (0xcb5, 0xcb9),
        (0xcde, 0xcde),
        (0xce0, 0xce1),
        (0xd05, 0xd0c),
        (0xd0e, 0xd10),
        (0xd12, 0xd28),
        (0xd2a, 0xd39),
        (0xd60, 0xd61),
        (0xe01, 0xe2e),
        (0xe30, 0xe30),
        (0xe32, 0xe33),
        (0xe40, 0xe45),
        (0xe81, 0xe82),
        (0xe84, 0xe84),
        (0xe87, 0xe88),
        (0xe8a, 0xe8a),
        (0xe8d, 0xe8d),
        (0xe94, 0xe97),
        (0xe99, 0xe9f),
        (0xea1, 0xea3),
        (0xea5, 0xea5),
        (0xea7, 0xea7),
        (0xeaa, 0xeab),
        (0xead, 0xeae),
        (0xeb0, 0xeb0),
        (0xeb2, 0xeb3),
        (0xebd, 0xebd),
        (0xec0, 0xec4),
        (0xf40, 0xf47),
        (0xf49, 0xf69),
        (0x10a0, 0x10c5),
        (0x10d0, 0x10f6),
        (0x1100, 0x1100),
        (0x1102, 0x1103),
        (0x1105, 0x1107),
        (0x1109, 0x1109),
        (0x110b, 0x110c),
        (0x110e, 0x1112),
        (0x113c, 0x113c),
        (0x113e, 0x113e),
        (0x1140, 0x1140),
        (0x114c, 0x114c),
        (0x114e, 0x114e),
        (0x1150, 0x1150),
        (0x1154, 0x1155),
        (0x1159, 0x1159),
        (0x115f, 0x1161),
        (0x1163, 0x1163),
        (0x1165, 0x1165),
        (0x1167, 0x1167),
        (0x1169, 0x1169),
        (0x116d, 0x116e),
        (0x1172, 0x1173),
        (0x1175, 0x1175),
        (0x119e, 0x119e),
        (0x11a8, 0x11a8),
        (0x11ab, 0x11ab),
        (0x11ae, 0x11af),
        (0x11b7, 0x11b8),
        (0x11ba, 0x11ba),
        (0x11bc, 0x11c2),
        (0x11eb, 0x11eb),
        (0x11f0, 0x11f0),
        (0x11f9, 0x11f9),
        (0x1e00, 0x1e9b),
        (0x1ea0, 0x1ef9),
        (0x1f00, 0x1f15),
        (0x1f18, 0x1f1d),
        (0x1f20, 0x1f45),
        (0x1f48, 0x1f4d),
        (0x1f50, 0x1f57),
        (0x1f59, 0x1f59),
        (0x1f5b, 0x1f5b),
        (0x1f5d, 0x1f5d),
        (0x1f5f, 0x1f7d),
        (0x1f80, 0x1fb4),
        (0x1fb6, 0x1fbc),
        (0x1fbe, 0x1fbe),
        (0x1fc2, 0x1fc4),
        (0x1fc6, 0x1fcc),
        (0x1fd0, 0x1fd3),
        (0x1fd6, 0x1fdb),
        (0x1fe0, 0x1fec),
        (0x1ff2, 0x1ff4),
        (0x1ff6, 0x1ffc),
        (0x2126, 0x2126),
        (0x212a, 0x212b),
        (0x212e, 0x212e),
        (0x2180, 0x2182),
        (0x3007, 0x3007),
        (0x3021, 0x3029),
        (0x3041, 0x3094),
        (0x30a1, 0x30fa),
        (0x3105, 0x312c),
        (0x4e00, 0x9fa5),
        (0xac00, 0xd7a3),
    ];
    const NAMECH: &[(u32, u32)] = &[
        (0xb7, 0xb7),
        (0xc0, 0xd6),
        (0xd8, 0xf6),
        (0xf8, 0x131),
        (0x134, 0x13e),
        (0x141, 0x148),
        (0x14a, 0x17e),
        (0x180, 0x1c3),
        (0x1cd, 0x1f0),
        (0x1f4, 0x1f5),
        (0x1fa, 0x217),
        (0x250, 0x2a8),
        (0x2bb, 0x2c1),
        (0x2d0, 0x2d1),
        (0x300, 0x345),
        (0x360, 0x361),
        (0x386, 0x38a),
        (0x38c, 0x38c),
        (0x38e, 0x3a1),
        (0x3a3, 0x3ce),
        (0x3d0, 0x3d6),
        (0x3da, 0x3da),
        (0x3dc, 0x3dc),
        (0x3de, 0x3de),
        (0x3e0, 0x3e0),
        (0x3e2, 0x3f3),
        (0x401, 0x40c),
        (0x40e, 0x44f),
        (0x451, 0x45c),
        (0x45e, 0x481),
        (0x483, 0x486),
        (0x490, 0x4c4),
        (0x4c7, 0x4c8),
        (0x4cb, 0x4cc),
        (0x4d0, 0x4eb),
        (0x4ee, 0x4f5),
        (0x4f8, 0x4f9),
        (0x531, 0x556),
        (0x559, 0x559),
        (0x561, 0x586),
        (0x591, 0x5a1),
        (0x5a3, 0x5b9),
        (0x5bb, 0x5bd),
        (0x5bf, 0x5bf),
        (0x5c1, 0x5c2),
        (0x5c4, 0x5c4),
        (0x5d0, 0x5ea),
        (0x5f0, 0x5f2),
        (0x621, 0x63a),
        (0x640, 0x652),
        (0x660, 0x669),
        (0x670, 0x6b7),
        (0x6ba, 0x6be),
        (0x6c0, 0x6ce),
        (0x6d0, 0x6d3),
        (0x6d5, 0x6e8),
        (0x6ea, 0x6ed),
        (0x6f0, 0x6f9),
        (0x901, 0x903),
        (0x905, 0x939),
        (0x93c, 0x94d),
        (0x951, 0x954),
        (0x958, 0x963),
        (0x966, 0x96f),
        (0x981, 0x983),
        (0x985, 0x98c),
        (0x98f, 0x990),
        (0x993, 0x9a8),
        (0x9aa, 0x9b0),
        (0x9b2, 0x9b2),
        (0x9b6, 0x9b9),
        (0x9bc, 0x9bc),
        (0x9be, 0x9c4),
        (0x9c7, 0x9c8),
        (0x9cb, 0x9cd),
        (0x9d7, 0x9d7),
        (0x9dc, 0x9dd),
        (0x9df, 0x9e3),
        (0x9e6, 0x9f1),
        (0xa02, 0xa02),
        (0xa05, 0xa0a),
        (0xa0f, 0xa10),
        (0xa13, 0xa28),
        (0xa2a, 0xa30),
        (0xa32, 0xa33),
        (0xa35, 0xa36),
        (0xa38, 0xa39),
        (0xa3c, 0xa3c),
        (0xa3e, 0xa42),
        (0xa47, 0xa48),
        (0xa4b, 0xa4d),
        (0xa59, 0xa5c),
        (0xa5e, 0xa5e),
        (0xa66, 0xa74),
        (0xa81, 0xa83),
        (0xa85, 0xa8b),
        (0xa8d, 0xa8d),
        (0xa8f, 0xa91),
        (0xa93, 0xaa8),
        (0xaaa, 0xab0),
        (0xab2, 0xab3),
        (0xab5, 0xab9),
        (0xabc, 0xac5),
        (0xac7, 0xac9),
        (0xacb, 0xacd),
        (0xae0, 0xae0),
        (0xae6, 0xaef),
        (0xb01, 0xb03),
        (0xb05, 0xb0c),
        (0xb0f, 0xb10),
        (0xb13, 0xb28),
        (0xb2a, 0xb30),
        (0xb32, 0xb33),
        (0xb36, 0xb39),
        (0xb3c, 0xb43),
        (0xb47, 0xb48),
        (0xb4b, 0xb4d),
        (0xb56, 0xb57),
        (0xb5c, 0xb5d),
        (0xb5f, 0xb61),
        (0xb66, 0xb6f),
        (0xb82, 0xb83),
        (0xb85, 0xb8a),
        (0xb8e, 0xb90),
        (0xb92, 0xb95),
        (0xb99, 0xb9a),
        (0xb9c, 0xb9c),
        (0xb9e, 0xb9f),
        (0xba3, 0xba4),
        (0xba8, 0xbaa),
        (0xbae, 0xbb5),
        (0xbb7, 0xbb9),
        (0xbbe, 0xbc2),
        (0xbc6, 0xbc8),
        (0xbca, 0xbcd),
        (0xbd7, 0xbd7),
        (0xbe7, 0xbef),
        (0xc01, 0xc03),
        (0xc05, 0xc0c),
        (0xc0e, 0xc10),
        (0xc12, 0xc28),
        (0xc2a, 0xc33),
        (0xc35, 0xc39),
        (0xc3e, 0xc44),
        (0xc46, 0xc48),
        (0xc4a, 0xc4d),
        (0xc55, 0xc56),
        (0xc60, 0xc61),
        (0xc66, 0xc6f),
        (0xc82, 0xc83),
        (0xc85, 0xc8c),
        (0xc8e, 0xc90),
        (0xc92, 0xca8),
        (0xcaa, 0xcb3),
        (0xcb5, 0xcb9),
        (0xcbe, 0xcc4),
        (0xcc6, 0xcc8),
        (0xcca, 0xccd),
        (0xcd5, 0xcd6),
        (0xcde, 0xcde),
        (0xce0, 0xce1),
        (0xce6, 0xcef),
        (0xd02, 0xd03),
        (0xd05, 0xd0c),
        (0xd0e, 0xd10),
        (0xd12, 0xd28),
        (0xd2a, 0xd39),
        (0xd3e, 0xd43),
        (0xd46, 0xd48),
        (0xd4a, 0xd4d),
        (0xd57, 0xd57),
        (0xd60, 0xd61),
        (0xd66, 0xd6f),
        (0xe01, 0xe2e),
        (0xe30, 0xe3a),
        (0xe40, 0xe4e),
        (0xe50, 0xe59),
        (0xe81, 0xe82),
        (0xe84, 0xe84),
        (0xe87, 0xe88),
        (0xe8a, 0xe8a),
        (0xe8d, 0xe8d),
        (0xe94, 0xe97),
        (0xe99, 0xe9f),
        (0xea1, 0xea3),
        (0xea5, 0xea5),
        (0xea7, 0xea7),
        (0xeaa, 0xeab),
        (0xead, 0xeae),
        (0xeb0, 0xeb9),
        (0xebb, 0xebd),
        (0xec0, 0xec4),
        (0xec6, 0xec6),
        (0xec8, 0xecd),
        (0xed0, 0xed9),
        (0xf18, 0xf19),
        (0xf20, 0xf29),
        (0xf35, 0xf35),
        (0xf37, 0xf37),
        (0xf39, 0xf39),
        (0xf3e, 0xf47),
        (0xf49, 0xf69),
        (0xf71, 0xf84),
        (0xf86, 0xf8b),
        (0xf90, 0xf95),
        (0xf97, 0xf97),
        (0xf99, 0xfad),
        (0xfb1, 0xfb7),
        (0xfb9, 0xfb9),
        (0x10a0, 0x10c5),
        (0x10d0, 0x10f6),
        (0x1100, 0x1100),
        (0x1102, 0x1103),
        (0x1105, 0x1107),
        (0x1109, 0x1109),
        (0x110b, 0x110c),
        (0x110e, 0x1112),
        (0x113c, 0x113c),
        (0x113e, 0x113e),
        (0x1140, 0x1140),
        (0x114c, 0x114c),
        (0x114e, 0x114e),
        (0x1150, 0x1150),
        (0x1154, 0x1155),
        (0x1159, 0x1159),
        (0x115f, 0x1161),
        (0x1163, 0x1163),
        (0x1165, 0x1165),
        (0x1167, 0x1167),
        (0x1169, 0x1169),
        (0x116d, 0x116e),
        (0x1172, 0x1173),
        (0x1175, 0x1175),
        (0x119e, 0x119e),
        (0x11a8, 0x11a8),
        (0x11ab, 0x11ab),
        (0x11ae, 0x11af),
        (0x11b7, 0x11b8),
        (0x11ba, 0x11ba),
        (0x11bc, 0x11c2),
        (0x11eb, 0x11eb),
        (0x11f0, 0x11f0),
        (0x11f9, 0x11f9),
        (0x1e00, 0x1e9b),
        (0x1ea0, 0x1ef9),
        (0x1f00, 0x1f15),
        (0x1f18, 0x1f1d),
        (0x1f20, 0x1f45),
        (0x1f48, 0x1f4d),
        (0x1f50, 0x1f57),
        (0x1f59, 0x1f59),
        (0x1f5b, 0x1f5b),
        (0x1f5d, 0x1f5d),
        (0x1f5f, 0x1f7d),
        (0x1f80, 0x1fb4),
        (0x1fb6, 0x1fbc),
        (0x1fbe, 0x1fbe),
        (0x1fc2, 0x1fc4),
        (0x1fc6, 0x1fcc),
        (0x1fd0, 0x1fd3),
        (0x1fd6, 0x1fdb),
        (0x1fe0, 0x1fec),
        (0x1ff2, 0x1ff4),
        (0x1ff6, 0x1ffc),
        (0x20d0, 0x20dc),
        (0x20e1, 0x20e1),
        (0x2126, 0x2126),
        (0x212a, 0x212b),
        (0x212e, 0x212e),
        (0x2180, 0x2182),
        (0x3005, 0x3005),
        (0x3007, 0x3007),
        (0x3021, 0x302f),
        (0x3031, 0x3035),
        (0x3041, 0x3094),
        (0x3099, 0x309a),
        (0x309d, 0x309e),
        (0x30a1, 0x30fa),
        (0x30fc, 0x30fe),
        (0x3105, 0x312c),
        (0x4e00, 0x9fa5),
        (0xac00, 0xd7a3),
    ];

    fn in_table(t: &[(u32, u32)], c: u32) -> bool {
        t.binary_search_by(|&(lo, hi)| {
            if c < lo {
                std::cmp::Ordering::Greater
            } else if c > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
    }

    fn name_start(c: char) -> bool {
        if c.is_ascii() {
            c.is_ascii_alphabetic() || c == '_' || c == ':'
        } else {
            in_table(NMSTRT, c as u32)
        }
    }

    fn name_char(c: char) -> bool {
        if c.is_ascii() {
            c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-' | '.')
        } else {
            in_table(NAMECH, c as u32)
        }
    }

    /// Why a token could not be scanned.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Tok {
        /// Invalid token at this buffer offset.
        Invalid(usize),
        /// Ran off the end of the buffer inside the token.
        Partial,
        /// Ran off the end inside a multi-byte character.
        PartialChar,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Enc {
        Utf8,
        Ascii,
        Latin1,
    }

    /// One character at `i` of the buffer.
    enum At {
        Ch(char, usize),
        Bad,
        Cut,
    }

    fn char_at(b: &[u8], i: usize, enc: Enc) -> At {
        let Some(&c) = b.get(i) else {
            return At::Cut;
        };
        if c < 0x80 {
            return match c {
                0x09 | 0x0a | 0x0d | 0x20..=0x7f => At::Ch(c as char, 1),
                _ => At::Bad,
            };
        }
        match enc {
            Enc::Ascii => At::Bad,
            Enc::Latin1 => At::Ch(char::from(c), 1),
            Enc::Utf8 => {
                let n = match c {
                    0xc2..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf4 => 4,
                    _ => return At::Bad,
                };
                if b.len() - i < n {
                    return At::Cut;
                }
                match std::str::from_utf8(&b[i..i + n]) {
                    Ok(s) => {
                        let ch = s.chars().next().unwrap_or('\0');
                        if ch == '\u{fffe}' || ch == '\u{ffff}' {
                            At::Bad
                        } else {
                            At::Ch(ch, n)
                        }
                    }
                    Err(_) => At::Bad,
                }
            }
        }
    }

    /// Position (1-based line, 0-based column in characters) tracker.
    #[derive(Clone, Copy)]
    struct Pos {
        line: usize,
        col: usize,
        after_cr: bool,
    }

    impl Pos {
        fn advance(&mut self, bytes: &[u8]) {
            for &b in bytes {
                match b {
                    b'\n' => {
                        if !self.after_cr {
                            self.line += 1;
                        }
                        self.col = 0;
                        self.after_cr = false;
                    }
                    b'\r' => {
                        self.line += 1;
                        self.col = 0;
                        self.after_cr = true;
                    }
                    _ => {
                        self.after_cr = false;
                        if b & 0xc0 != 0x80 {
                            self.col += 1;
                        }
                    }
                }
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Phase {
        /// Nothing consumed yet (an XML declaration is allowed).
        Start,
        Prolog,
        Content,
        Epilog,
    }

    struct Open {
        raw: String,
        qname: String,
        bindings: usize,
    }

    struct Attr {
        name: (usize, usize),
        value: (usize, usize),
    }

    struct StartTag {
        name: (usize, usize),
        attrs: Vec<Attr>,
        empty: bool,
        end: usize,
    }

    struct Parser<'a, R: Read, H: Handler> {
        src: R,
        h: &'a mut H,
        buf: Vec<u8>,
        off: usize,
        pos: Pos,
        eof: bool,
        phase: Phase,
        enc: Enc,
        stack: Vec<Open>,
        ns: Vec<(String, String)>,
    }

    fn expat_err(msg: &str, p: Pos) -> XmlFail {
        XmlFail::Expat(format!("{msg}: line {}, column {}", p.line, p.col))
    }

    enum Step {
        Go,
        More,
        Done,
    }

    /// Parse `src` to the end, driving `h`.
    pub fn parse<R: Read, H: Handler>(src: R, h: &mut H) -> Result<(), XmlFail> {
        let mut p = Parser {
            src,
            h,
            buf: Vec::new(),
            off: 0,
            pos: Pos { line: 1, col: 0, after_cr: false },
            eof: false,
            phase: Phase::Start,
            enc: Enc::Utf8,
            stack: Vec::new(),
            ns: Vec::new(),
        };
        loop {
            match p.step()? {
                Step::Go => {}
                Step::More => p.fill()?,
                Step::Done => return Ok(()),
            }
        }
    }

    fn io_to_fail(e: &std::io::Error) -> XmlFail {
        XmlFail::Io(io_fail(e))
    }

    impl<R: Read, H: Handler> Parser<'_, R, H> {
        fn fill(&mut self) -> Result<(), XmlFail> {
            self.buf.drain(..self.off);
            self.off = 0;
            let mut chunk = vec![0u8; CHUNK];
            let mut n = 0;
            while n < CHUNK {
                match self.src.read(&mut chunk[n..]) {
                    Ok(0) => break,
                    Ok(k) => n += k,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(io_to_fail(&e)),
                }
            }
            if n < CHUNK {
                self.eof = true;
            }
            chunk.truncate(n);
            if self.enc == Enc::Latin1 {
                let text: String = chunk.iter().map(|&b| char::from(b)).collect();
                self.buf.extend_from_slice(text.as_bytes());
            } else {
                self.buf.extend_from_slice(&chunk);
            }
            Ok(())
        }

        /// Position of buffer offset `at` (absolute within `self.buf`).
        fn pos_at(&self, at: usize) -> Pos {
            let mut p = self.pos;
            p.advance(&self.buf[self.off..at.max(self.off)]);
            p
        }

        fn consume_to(&mut self, to: usize) {
            let (from, to) = (self.off, to);
            self.pos.advance(&self.buf[from..to]);
            self.off = to;
        }

        fn fail_at(&self, msg: &str, at: usize) -> XmlFail {
            expat_err(msg, self.pos_at(at))
        }

        fn tok_err(&self, e: Tok, start: usize) -> XmlFail {
            match e {
                Tok::Invalid(at) => self.fail_at("not well-formed (invalid token)", at),
                Tok::Partial => self.fail_at("unclosed token", start),
                Tok::PartialChar => self.fail_at("partial character", start),
            }
        }

        /// Report a scan failure, or ask for more data when the buffer is not final.
        fn scan_fail(&self, e: Tok, start: usize) -> Result<Step, XmlFail> {
            match e {
                Tok::Invalid(_) => Err(self.tok_err(e, start)),
                _ if !self.eof => Ok(Step::More),
                _ => Err(self.tok_err(e, start)),
            }
        }

        fn step(&mut self) -> Result<Step, XmlFail> {
            if self.phase == Phase::Start && self.off == 0 && self.pos.line == 1 && self.pos.col == 0 {
                // The byte order mark is not part of the document.
                if self.buf.len() < 3 && !self.eof {
                    return Ok(Step::More);
                }
                if self.buf.starts_with(&[0xef, 0xbb, 0xbf]) {
                    self.off = 3;
                }
            }
            if self.off >= self.buf.len() {
                if !self.eof {
                    return Ok(Step::More);
                }
                return match self.phase {
                    Phase::Epilog => Ok(Step::Done),
                    _ => Err(self.fail_at("no element found", self.off)),
                };
            }
            match self.phase {
                Phase::Start | Phase::Prolog => self.prolog(),
                Phase::Content => self.content(),
                Phase::Epilog => self.epilog(),
            }
        }

        // ---------------------------------------------------------------- scanners

        fn is_ws(b: u8) -> bool {
            matches!(b, b' ' | b'\t' | b'\r' | b'\n')
        }

        /// Scan a name starting at `i` (which must start one).
        fn scan_name(&self, i: usize) -> Result<usize, Tok> {
            let b = &self.buf;
            match char_at(b, i, self.enc) {
                At::Ch(c, n) if name_start(c) => self.name_rest(i + n),
                At::Cut => Err(if i >= b.len() { Tok::Partial } else { Tok::PartialChar }),
                _ => Err(Tok::Invalid(i)),
            }
        }

        fn name_rest(&self, mut j: usize) -> Result<usize, Tok> {
            loop {
                match char_at(&self.buf, j, self.enc) {
                    At::Ch(c, n) if name_char(c) => j += n,
                    At::Cut if j < self.buf.len() => return Err(Tok::PartialChar),
                    _ => return Ok(j),
                }
            }
        }

        fn skip_ws(&self, mut j: usize) -> usize {
            while self.buf.get(j).is_some_and(|&b| Self::is_ws(b)) {
                j += 1;
            }
            j
        }

        /// `&...;` at `i`: the end of the reference and what it names.
        fn scan_ref(&self, i: usize) -> Result<(usize, RefKind), Tok> {
            let b = &self.buf;
            let mut j = i + 1;
            let Some(&c) = b.get(j) else {
                return Err(Tok::Partial);
            };
            if c == b'#' {
                j += 1;
                let hex = b.get(j) == Some(&b'x');
                if hex {
                    j += 1;
                }
                let start = j;
                let mut val: u32 = 0;
                let mut over = false;
                loop {
                    let Some(&d) = b.get(j) else {
                        return Err(Tok::Partial);
                    };
                    let dv = if hex { (d as char).to_digit(16) } else { (d as char).to_digit(10) };
                    match dv {
                        Some(v) => {
                            let radix = if hex { 16 } else { 10 };
                            match val.checked_mul(radix).and_then(|x| x.checked_add(v)) {
                                Some(x) if x <= 0x10ffff => val = x,
                                _ => over = true,
                            }
                            j += 1;
                        }
                        None if j > start && d == b';' => {
                            return Ok((j + 1, RefKind::Char(if over { None } else { Some(val) })));
                        }
                        None => return Err(Tok::Invalid(j)),
                    }
                }
            }
            let e = match char_at(b, j, self.enc) {
                At::Ch(ch, n) if name_start(ch) => self.name_rest(j + n)?,
                At::Cut => return Err(Tok::PartialChar),
                _ => return Err(Tok::Invalid(j)),
            };
            match b.get(e) {
                Some(b';') => Ok((e + 1, RefKind::Entity(j, e))),
                Some(_) => Err(Tok::Invalid(e)),
                None => Err(Tok::Partial),
            }
        }

        /// Expand a reference to its text, or the expat error and the position to blame.
        fn ref_text(&self, i: usize, end: usize, kind: &RefKind) -> Result<String, XmlFail> {
            match kind {
                RefKind::Char(Some(v)) => match char::from_u32(*v) {
                    Some(c)
                        if matches!(*v, 0x9 | 0xa | 0xd | 0x20..=0xd7ff | 0xe000..=0xfffd | 0x10000..=0x10ffff) =>
                    {
                        Ok(c.to_string())
                    }
                    _ => Err(self.fail_at("reference to invalid character number", i)),
                },
                RefKind::Char(None) => Err(self.fail_at("reference to invalid character number", i)),
                RefKind::Entity(a, z) => match std::str::from_utf8(&self.buf[*a..*z]).unwrap_or("") {
                    "amp" => Ok("&".into()),
                    "lt" => Ok("<".into()),
                    "gt" => Ok(">".into()),
                    "apos" => Ok("'".into()),
                    "quot" => Ok("\"".into()),
                    _ => {
                        let _ = end;
                        Err(self.fail_at("undefined entity", i))
                    }
                },
            }
        }

        /// `<!--` comment at `i`: the offset after it.
        fn scan_comment(&self, i: usize) -> Result<usize, Tok> {
            let b = &self.buf;
            match b.get(i + 3) {
                None => return Err(Tok::Partial),
                Some(b'-') => {}
                Some(_) => return Err(Tok::Invalid(i + 3)),
            }
            let mut k = i + 4;
            loop {
                match char_at(b, k, self.enc) {
                    At::Ch('-', _) => match b.get(k + 1) {
                        None => return Err(Tok::Partial),
                        Some(b'-') => match b.get(k + 2) {
                            None => return Err(Tok::Partial),
                            Some(b'>') => return Ok(k + 3),
                            Some(_) => return Err(Tok::Invalid(k + 2)),
                        },
                        Some(_) => k += 1,
                    },
                    At::Ch(_, n) => k += n,
                    At::Bad => return Err(Tok::Invalid(k)),
                    At::Cut => return Err(if k >= b.len() { Tok::Partial } else { Tok::PartialChar }),
                }
            }
        }

        /// `<?target ...?>` at `i`: (target end, token end, is the lowercase `xml` target).
        fn scan_pi(&self, i: usize) -> Result<(usize, usize, bool), Tok> {
            let b = &self.buf;
            let ts = i + 2;
            let te = self.scan_name(ts)?;
            let mut is_decl = false;
            if te - ts == 3 {
                let t = &b[ts..te];
                let up = t.iter().any(|c| matches!(c, b'X' | b'M' | b'L'));
                if t.eq_ignore_ascii_case(b"xml") {
                    if up {
                        return Err(Tok::Invalid(te));
                    }
                    is_decl = true;
                }
            }
            let mut k = match b.get(te) {
                None => return Err(Tok::Partial),
                Some(&c) if Self::is_ws(c) => te + 1,
                Some(b'?') => {
                    return match b.get(te + 1) {
                        None => Err(Tok::Partial),
                        Some(b'>') => Ok((te, te + 2, is_decl)),
                        Some(_) => Err(Tok::Invalid(te + 1)),
                    }
                }
                Some(_) => return Err(Tok::Invalid(te)),
            };
            loop {
                match char_at(b, k, self.enc) {
                    At::Ch('?', _) => match b.get(k + 1) {
                        None => return Err(Tok::Partial),
                        Some(b'>') => return Ok((te, k + 2, is_decl)),
                        Some(_) => k += 1,
                    },
                    At::Ch(_, n) => k += n,
                    At::Bad => return Err(Tok::Invalid(k)),
                    At::Cut => return Err(if k >= b.len() { Tok::Partial } else { Tok::PartialChar }),
                }
            }
        }

        fn scan_end_tag(&self, i: usize) -> Result<((usize, usize), usize), Tok> {
            let ns = i + 2;
            let ne = self.scan_name(ns)?;
            let j = self.skip_ws(ne);
            match self.buf.get(j) {
                None => Err(Tok::Partial),
                Some(b'>') => Ok(((ns, ne), j + 1)),
                Some(_) => Err(Tok::Invalid(j)),
            }
        }

        fn scan_start_tag(&self, i: usize) -> Result<StartTag, Tok> {
            let b = &self.buf;
            let ne = self.scan_name(i + 1)?;
            let name = (i + 1, ne);
            let mut j = ne;
            let mut attrs: Vec<Attr> = Vec::new();
            let mut had_ws = false;
            loop {
                let Some(&c) = b.get(j) else {
                    return Err(Tok::Partial);
                };
                match c {
                    b'>' => return Ok(StartTag { name, attrs, empty: false, end: j + 1 }),
                    b'/' => {
                        return match b.get(j + 1) {
                            None => Err(Tok::Partial),
                            Some(b'>') => Ok(StartTag { name, attrs, empty: true, end: j + 2 }),
                            Some(_) => Err(Tok::Invalid(j + 1)),
                        }
                    }
                    c if Self::is_ws(c) => {
                        j = self.skip_ws(j);
                        had_ws = true;
                        continue;
                    }
                    _ if had_ws => {}
                    _ => return Err(Tok::Invalid(j)),
                }
                // an attribute: name S? = S? quoted value
                let an = self.scan_name(j)?;
                let aname = (j, an);
                j = self.skip_ws(an);
                match b.get(j) {
                    None => return Err(Tok::Partial),
                    Some(b'=') => j += 1,
                    Some(_) => return Err(Tok::Invalid(j)),
                }
                j = self.skip_ws(j);
                let q = match b.get(j) {
                    None => return Err(Tok::Partial),
                    Some(&q @ (b'"' | b'\'')) => q,
                    Some(_) => return Err(Tok::Invalid(j)),
                };
                j += 1;
                let vstart = j;
                loop {
                    match char_at(b, j, self.enc) {
                        At::Ch(c, n) => {
                            if c as u32 == u32::from(q) {
                                break;
                            }
                            match c {
                                '<' => return Err(Tok::Invalid(j)),
                                '&' => j = self.scan_ref(j)?.0,
                                _ => j += n,
                            }
                        }
                        At::Bad => return Err(Tok::Invalid(j)),
                        At::Cut => {
                            return Err(if j >= b.len() { Tok::Partial } else { Tok::PartialChar })
                        }
                    }
                }
                attrs.push(Attr { name: aname, value: (vstart, j) });
                j += 1;
                had_ws = false;
            }
        }

        // ------------------------------------------------------------------ driver

        fn lt_kind(&self, i: usize) -> Result<u8, Tok> {
            // The byte after '<' decides the token kind.
            match self.buf.get(i + 1) {
                None => Err(Tok::Partial),
                Some(&c) => Ok(c),
            }
        }

        fn prolog(&mut self) -> Result<Step, XmlFail> {
            let i = self.off;
            let c = self.buf[i];
            if Self::is_ws(c) {
                let j = self.skip_ws(i);
                self.consume_to(j);
                self.phase = Phase::Prolog;
                return Ok(Step::Go);
            }
            if c != b'<' {
                return match char_at(&self.buf, i, self.enc) {
                    At::Ch(ch, _) if name_start(ch) || ch.is_ascii_punctuation() => {
                        Err(self.fail_at("syntax error", i))
                    }
                    At::Ch(..) => Err(self.fail_at("syntax error", i)),
                    At::Bad => Err(self.fail_at("not well-formed (invalid token)", i)),
                    At::Cut if self.eof => Err(self.fail_at("partial character", i)),
                    At::Cut => Ok(Step::More),
                };
            }
            let k = match self.lt_kind(i) {
                Ok(k) => k,
                Err(e) => return self.scan_fail(e, i),
            };
            match k {
                b'?' => match self.scan_pi(i) {
                    Ok((te, end, decl)) => {
                        if decl {
                            if self.phase == Phase::Start && i == self.start_off() {
                                self.xml_decl(i, te, end)?;
                                self.phase = Phase::Prolog;
                            } else {
                                return Err(self.fail_at(
                                    "XML or text declaration not at start of entity",
                                    i,
                                ));
                            }
                        }
                        self.consume_to(end);
                        self.phase = Phase::Prolog;
                        Ok(Step::Go)
                    }
                    Err(e) => self.scan_fail(e, i),
                },
                b'!' => match self.buf.get(i + 2) {
                    None => self.scan_fail(Tok::Partial, i),
                    Some(b'-') => match self.scan_comment(i) {
                        Ok(end) => {
                            self.consume_to(end);
                            self.phase = Phase::Prolog;
                            Ok(Step::Go)
                        }
                        Err(e) => self.scan_fail(e, i),
                    },
                    Some(b'D') => self.doctype(i),
                    Some(_) => Err(self.fail_at("not well-formed (invalid token)", i + 2)),
                },
                _ => match char_at(&self.buf, i + 1, self.enc) {
                    At::Ch(ch, _) if name_start(ch) => {
                        self.phase = Phase::Content;
                        self.start_tag(i)
                    }
                    At::Cut => self.scan_fail(Tok::PartialChar, i),
                    _ => Err(self.fail_at("not well-formed (invalid token)", i + 1)),
                },
            }
        }

        /// Offset of the first byte after an optional byte order mark.
        fn start_off(&self) -> usize {
            if self.buf.starts_with(&[0xef, 0xbb, 0xbf]) {
                3
            } else {
                0
            }
        }

        /// `<!DOCTYPE ...`: well-formed up to `[` or `>` means the declaration handler runs.
        fn doctype(&mut self, i: usize) -> Result<Step, XmlFail> {
            const KW: &[u8] = b"<!DOCTYPE";
            let b = &self.buf;
            if b.len() < i + KW.len() {
                return self.scan_fail(Tok::Partial, i);
            }
            let mut j = i + KW.len();
            let syntax = |s: &Self, at: usize| s.fail_at("syntax error", at);
            if &b[i..j] != KW || b.get(j).is_some_and(|&c| !Self::is_ws(c)) {
                return Err(syntax(self, i));
            }
            let mut stage = 0; // 0 name, 1 after name, 2 after SYSTEM/PUBLIC keyword, 3 after literal(s)
            let mut lits_needed = 0;
            loop {
                j = self.skip_ws(j);
                let Some(&c) = self.buf.get(j) else {
                    return self.scan_fail(Tok::Partial, i);
                };
                match c {
                    b'>' | b'[' if stage >= 1 && lits_needed == 0 => {
                        return match self.h.deny_declaration() {
                            Ok(()) => Err(self.fail_at("syntax error", j)),
                            Err(f) => Err(XmlFail::Handler(f)),
                        };
                    }
                    b'"' | b'\'' if lits_needed > 0 => {
                        let Some(rel) = self.buf[j + 1..].iter().position(|&x| x == c) else {
                            return self.scan_fail(Tok::Partial, i);
                        };
                        j += rel + 2;
                        lits_needed -= 1;
                    }
                    _ => {
                        let start = j;
                        match char_at(&self.buf, j, self.enc) {
                            At::Ch(ch, _) if name_start(ch) => {
                                let e = match self.name_rest(j + 1) {
                                    Ok(e) => e,
                                    Err(t) => return self.scan_fail(t, i),
                                };
                                let word = &self.buf[start..e];
                                if stage == 0 {
                                    stage = 1;
                                } else if stage == 1 && word == b"SYSTEM" {
                                    stage = 2;
                                    lits_needed = 1;
                                } else if stage == 1 && word == b"PUBLIC" {
                                    stage = 2;
                                    lits_needed = 2;
                                } else {
                                    return Err(syntax(self, start));
                                }
                                j = e;
                            }
                            At::Cut => return self.scan_fail(Tok::PartialChar, i),
                            _ => return Err(syntax(self, start)),
                        }
                    }
                }
            }
        }

        fn epilog(&mut self) -> Result<Step, XmlFail> {
            let i = self.off;
            let c = self.buf[i];
            if Self::is_ws(c) {
                let j = self.skip_ws(i);
                self.consume_to(j);
                return Ok(Step::Go);
            }
            if c == b'<' {
                let k = match self.lt_kind(i) {
                    Ok(k) => k,
                    Err(e) => return self.scan_fail(e, i),
                };
                match k {
                    b'?' => {
                        return match self.scan_pi(i) {
                            Ok((_, end, decl)) => {
                                if decl {
                                    return Err(self.fail_at(
                                        "XML or text declaration not at start of entity",
                                        i,
                                    ));
                                }
                                self.consume_to(end);
                                Ok(Step::Go)
                            }
                            Err(e) => self.scan_fail(e, i),
                        }
                    }
                    b'!' if self.buf.get(i + 2) == Some(&b'-') => {
                        return match self.scan_comment(i) {
                            Ok(end) => {
                                self.consume_to(end);
                                Ok(Step::Go)
                            }
                            Err(e) => self.scan_fail(e, i),
                        }
                    }
                    _ => {
                        return match char_at(&self.buf, i + 1, self.enc) {
                            At::Ch(ch, _) if name_start(ch) => {
                                Err(self.fail_at("junk after document element", i))
                            }
                            At::Cut => self.scan_fail(Tok::PartialChar, i),
                            _ => Err(self.fail_at("not well-formed (invalid token)", i + 1)),
                        }
                    }
                }
            }
            match char_at(&self.buf, i, self.enc) {
                At::Bad => Err(self.fail_at("not well-formed (invalid token)", i)),
                At::Cut if !self.eof => Ok(Step::More),
                At::Cut => Err(self.fail_at("partial character", i)),
                At::Ch(..) => Err(self.fail_at("junk after document element", i)),
            }
        }

        fn content(&mut self) -> Result<Step, XmlFail> {
            let i = self.off;
            match self.buf[i] {
                b'<' => self.content_lt(i),
                b'&' => match self.scan_ref(i) {
                    Ok((end, kind)) => {
                        let t = self.ref_text(i, end, &kind)?;
                        self.h.chars(&t);
                        self.consume_to(end);
                        Ok(Step::Go)
                    }
                    Err(e) => self.scan_fail(e, i),
                },
                _ => self.content_text(i),
            }
        }

        fn content_text(&mut self, i: usize) -> Result<Step, XmlFail> {
            let b = &self.buf;
            let mut j = i;
            let mut stop_more = false;
            while j < b.len() {
                let c = b[j];
                match c {
                    b'<' | b'&' => break,
                    b']' => {
                        let n1 = b.get(j + 1).copied();
                        let n2 = b.get(j + 2).copied();
                        if n1 == Some(b']') && n2 == Some(b'>') {
                            if j > i {
                                break;
                            }
                            return Err(self.fail_at("not well-formed (invalid token)", j + 2));
                        }
                        if !self.eof && (n1.is_none() || (n1 == Some(b']') && n2.is_none())) {
                            stop_more = true;
                            break;
                        }
                        j += 1;
                    }
                    b'\r' if j + 1 >= b.len() && !self.eof => {
                        stop_more = true;
                        break;
                    }
                    c if c < 0x80 => {
                        if char_at(b, j, self.enc) == At::Bad {
                            if j > i {
                                break;
                            }
                            return Err(self.fail_at("not well-formed (invalid token)", j));
                        }
                        j += 1;
                    }
                    _ => match char_at(b, j, self.enc) {
                        At::Ch(_, n) => j += n,
                        At::Bad => {
                            if j > i {
                                break;
                            }
                            return Err(self.fail_at("not well-formed (invalid token)", j));
                        }
                        At::Cut => {
                            if j > i {
                                break;
                            }
                            return self.scan_fail(Tok::PartialChar, i);
                        }
                    },
                }
            }
            if j == i {
                return if stop_more { Ok(Step::More) } else { self.scan_fail(Tok::Partial, i) };
            }
            let text = String::from_utf8_lossy(&b[i..j]).replace("\r\n", "\n").replace('\r', "\n");
            self.h.chars(&text);
            self.consume_to(j);
            Ok(Step::Go)
        }

        fn content_lt(&mut self, i: usize) -> Result<Step, XmlFail> {
            let k = match self.lt_kind(i) {
                Ok(k) => k,
                Err(e) => return self.scan_fail(e, i),
            };
            match k {
                b'/' => match self.scan_end_tag(i) {
                    Ok(((a, z), end)) => {
                        let raw = &self.buf[a..z];
                        let top = self.stack.last().map(|o| o.raw.as_bytes());
                        if top != Some(raw) {
                            return Err(self.fail_at("mismatched tag", a));
                        }
                        let open = self.stack.pop().expect("open element");
                        self.ns.truncate(open.bindings);
                        let r = self.h.end(&open.qname);
                        self.consume_to(end);
                        if self.stack.is_empty() {
                            self.phase = Phase::Epilog;
                        }
                        r.map_err(XmlFail::Handler)?;
                        Ok(Step::Go)
                    }
                    Err(e) => self.scan_fail(e, i),
                },
                b'!' => match self.buf.get(i + 2) {
                    None => self.scan_fail(Tok::Partial, i),
                    Some(b'-') => match self.scan_comment(i) {
                        Ok(end) => {
                            self.consume_to(end);
                            Ok(Step::Go)
                        }
                        Err(e) => self.scan_fail(e, i),
                    },
                    Some(b'[') => self.cdata(i),
                    Some(_) => Err(self.fail_at("not well-formed (invalid token)", i + 2)),
                },
                b'?' => match self.scan_pi(i) {
                    Ok((_, end, decl)) => {
                        if decl {
                            return Err(self.fail_at(
                                "XML or text declaration not at start of entity",
                                i,
                            ));
                        }
                        self.consume_to(end);
                        Ok(Step::Go)
                    }
                    Err(e) => self.scan_fail(e, i),
                },
                _ => match char_at(&self.buf, i + 1, self.enc) {
                    At::Ch(ch, _) if name_start(ch) => self.start_tag(i),
                    At::Cut => self.scan_fail(Tok::PartialChar, i),
                    _ => Err(self.fail_at("not well-formed (invalid token)", i + 1)),
                },
            }
        }

        fn cdata(&mut self, i: usize) -> Result<Step, XmlFail> {
            const HDR: &[u8] = b"<![CDATA[";
            let b = &self.buf;
            for (k, &h) in HDR.iter().enumerate() {
                match b.get(i + k) {
                    None => return self.scan_fail(Tok::Partial, i),
                    Some(&c) if c == h => {}
                    Some(_) => return Err(self.fail_at("not well-formed (invalid token)", i + k)),
                }
            }
            let start = i + HDR.len();
            let mut j = start;
            loop {
                if j + 2 < b.len() + 0 && b[j] == b']' && b[j + 1] == b']' && b[j + 2] == b'>' {
                    break;
                }
                match char_at(b, j, self.enc) {
                    At::Ch(_, n) => j += n,
                    At::Bad => return Err(self.fail_at("not well-formed (invalid token)", j)),
                    At::Cut => {
                        if self.eof {
                            if j >= b.len() {
                                return Err(self.fail_at("unclosed CDATA section", b.len()));
                            }
                            return Err(self.fail_at("partial character", j));
                        }
                        return Ok(Step::More);
                    }
                }
                if j + 2 >= b.len() && !(j + 2 < b.len()) && j >= b.len() {
                    // loop re-checks via Cut
                }
            }
            let text = String::from_utf8_lossy(&b[start..j]).replace("\r\n", "\n").replace('\r', "\n");
            if !text.is_empty() {
                self.h.chars(&text);
            }
            self.consume_to(j + 3);
            Ok(Step::Go)
        }

        /// Expand an attribute value (`CDATA` normalisation, references).
        fn attr_value(&self, a: usize, z: usize) -> Result<String, XmlFail> {
            let b = &self.buf;
            let mut out = String::new();
            let mut j = a;
            while j < z {
                match b[j] {
                    b'&' => {
                        let (end, kind) = self
                            .scan_ref(j)
                            .map_err(|e| self.tok_err(e, j))?;
                        out.push_str(&self.ref_text(j, end, &kind)?);
                        j = end;
                    }
                    b'\r' => {
                        out.push(' ');
                        j += if b.get(j + 1) == Some(&b'\n') && j + 1 < z { 2 } else { 1 };
                    }
                    b'\n' | b'\t' => {
                        out.push(' ');
                        j += 1;
                    }
                    _ => {
                        let n = match char_at(b, j, self.enc) {
                            At::Ch(_, n) => n,
                            _ => 1,
                        };
                        out.push_str(&String::from_utf8_lossy(&b[j..j + n]));
                        j += n;
                    }
                }
            }
            Ok(out)
        }

        fn lookup_ns(&self, prefix: &str) -> Option<&str> {
            if prefix == "xml" {
                return Some(NS_XML);
            }
            self.ns
                .iter()
                .rev()
                .find(|(p, _)| p == prefix)
                .map(|(_, u)| u.as_str())
                .filter(|u| !u.is_empty() || !prefix.is_empty() && false)
        }

        fn start_tag(&mut self, i: usize) -> Result<Step, XmlFail> {
            let tag = match self.scan_start_tag(i) {
                Ok(t) => t,
                Err(e) => return self.scan_fail(e, i),
            };
            let raw = String::from_utf8_lossy(&self.buf[tag.name.0..tag.name.1]).into_owned();
            // attributes: duplicates and values in order, as storeAtts does
            let mut seen: HashSet<String> = HashSet::new();
            let mut attrs: Vec<(String, String)> = Vec::new();
            for a in &tag.attrs {
                let an = String::from_utf8_lossy(&self.buf[a.name.0..a.name.1]).into_owned();
                if !seen.insert(an.clone()) {
                    return Err(self.fail_at("duplicate attribute", a.name.0));
                }
                let v = self.attr_value(a.value.0, a.value.1)?;
                attrs.push((an, v));
            }
            // namespace declarations
            let bindings_before = self.ns.len();
            let mut decls: Vec<(String, String)> = Vec::new();
            let mut plain: Vec<(String, String)> = Vec::new();
            for (n, v) in attrs {
                if n == "xmlns" {
                    decls.push((String::new(), v));
                } else if let Some(p) = n.strip_prefix("xmlns:") {
                    decls.push((p.to_string(), v));
                } else {
                    plain.push((n, v));
                }
            }
            for (p, u) in &decls {
                let bad = |m: &str| Err(self.fail_at(m, i));
                if p == "xmlns" {
                    return bad("reserved prefix (xmlns) must not be declared or undeclared");
                }
                if p == "xml" {
                    if u != NS_XML {
                        return bad("reserved prefix (xml) must not be undeclared or bound to another namespace name");
                    }
                } else if u == NS_XML || u == NS_XMLNS {
                    return bad("prefix must not be bound to one of the reserved namespace names");
                }
                if !p.is_empty() && u.is_empty() {
                    return bad("must not undeclare prefix");
                }
            }
            for (p, u) in decls {
                self.ns.push((p, u));
            }
            let split = |n: &str| n.split_once(':').map(|(p, l)| (p.to_string(), l.to_string()));
            let qname = match split(&raw) {
                Some((p, l)) => match self.lookup_ns(&p) {
                    Some(u) if !p.is_empty() => format!("{u} {l}"),
                    _ => {
                        self.ns.truncate(bindings_before);
                        return Err(self.fail_at("unbound prefix", i));
                    }
                },
                None => match self.lookup_ns("") {
                    Some(u) if !u.is_empty() => format!("{u} {raw}"),
                    _ => raw.clone(),
                },
            };
            let mut out_attrs: Vec<(String, String)> = Vec::new();
            for (n, v) in plain {
                let key = match split(&n) {
                    Some((p, l)) => match self.lookup_ns(&p) {
                        Some(u) if !p.is_empty() => format!("{u} {l}"),
                        _ => {
                            self.ns.truncate(bindings_before);
                            return Err(self.fail_at("unbound prefix", i));
                        }
                    },
                    None => n,
                };
                if out_attrs.iter().any(|(k, _)| *k == key) {
                    self.ns.truncate(bindings_before);
                    return Err(self.fail_at("duplicate attribute", i));
                }
                out_attrs.push((key, v));
            }
            self.consume_to(tag.end);
            self.stack.push(Open { raw, qname: qname.clone(), bindings: bindings_before });
            self.phase = Phase::Content;
            self.h.start(&qname, &out_attrs).map_err(XmlFail::Handler)?;
            if tag.empty {
                let open = self.stack.pop().expect("open element");
                self.ns.truncate(open.bindings);
                self.h.end(&open.qname).map_err(XmlFail::Handler)?;
                if self.stack.is_empty() {
                    self.phase = Phase::Epilog;
                }
            }
            Ok(Step::Go)
        }

        /// The XML declaration `<?xml ... ?>` at the start of the document.
        fn xml_decl(&mut self, i: usize, te: usize, end: usize) -> Result<(), XmlFail> {
            let bad = |s: &Self, at: usize| Err(s.fail_at("XML declaration not well-formed", at));
            let body = self.buf[te..end - 2].to_vec();
            let abs = te;
            let mut j = 0;
            let skip = |j: &mut usize| {
                while body.get(*j).is_some_and(|&c| Self::is_ws(c)) {
                    *j += 1;
                }
            };
            // pseudo attribute: name S? = S? quoted
            let mut attr = |j: &mut usize, want: &[u8], need_ws: bool| -> Result<Option<(usize, String)>, usize> {
                let before = *j;
                skip(j);
                if need_ws && *j == before {
                    return Err(abs + *j);
                }
                if *j >= body.len() {
                    return Ok(None);
                }
                if !body[*j..].starts_with(want) {
                    return Ok(None);
                }
                *j += want.len();
                skip(j);
                if body.get(*j) != Some(&b'=') {
                    return Err(abs + *j);
                }
                *j += 1;
                skip(j);
                let q = match body.get(*j) {
                    Some(&q @ (b'"' | b'\'')) => q,
                    _ => return Err(abs + *j),
                };
                *j += 1;
                let vs = *j;
                while body.get(*j).is_some_and(|&c| c != q) {
                    *j += 1;
                }
                if *j >= body.len() {
                    return Err(abs + vs);
                }
                let v = String::from_utf8_lossy(&body[vs..*j]).into_owned();
                *j += 1;
                Ok(Some((abs + vs, v)))
            };
            let Some(first) = body.first() else {
                return bad(self, te);
            };
            if !Self::is_ws(*first) {
                return bad(self, te);
            }
            let version = match attr(&mut j, b"version", true) {
                Ok(Some(v)) => v,
                Ok(None) => return bad(self, abs + j),
                Err(at) => return bad(self, at),
            };
            let vb = version.1.as_bytes();
            if !(vb.len() >= 3 && vb.starts_with(b"1.") && vb[2..].iter().all(u8::is_ascii_digit)) {
                return bad(self, version.0);
            }
            let mut encoding: Option<(usize, String)> = None;
            let save = j;
            match attr(&mut j, b"encoding", true) {
                Ok(Some(e)) => encoding = Some(e),
                Ok(None) => j = save,
                Err(at) => return bad(self, at),
            }
            let save = j;
            match attr(&mut j, b"standalone", true) {
                Ok(Some((at, v))) => {
                    if v != "yes" && v != "no" {
                        return bad(self, at);
                    }
                }
                Ok(None) => j = save,
                Err(at) => return bad(self, at),
            }
            skip(&mut j);
            if j < body.len() {
                return bad(self, abs + j);
            }
            if let Some((at, name)) = encoding {
                let nb = name.as_bytes();
                let valid = nb.first().is_some_and(u8::is_ascii_alphabetic)
                    && nb.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
                if !valid {
                    return bad(self, at);
                }
                let l = name.to_ascii_lowercase();
                match l.as_str() {
                    "utf-8" | "utf8" => {}
                    "us-ascii" | "ascii" => self.enc = Enc::Ascii,
                    _ if l.starts_with("utf-16") || l.starts_with("utf16") || l.starts_with("ucs-") => {
                        return Err(self.fail_at("encoding specified in XML declaration is incorrect", at));
                    }
                    _ if l.starts_with("iso-8859-")
                        || l.starts_with("iso8859")
                        || l.starts_with("windows-125")
                        || l.starts_with("cp125")
                        || l.starts_with("latin") =>
                    {
                        self.enc = Enc::Latin1;
                        // The rest of the buffered input is read in this encoding too.
                        let rest: String = self.buf[end..].iter().map(|&b| char::from(b)).collect();
                        self.buf.truncate(end);
                        self.buf.extend_from_slice(rest.as_bytes());
                    }
                    _ => {
                        return Err(XmlFail::Io(ScanFail::Unhandled(format!(
                            "LookupError: unknown encoding: {name}"
                        ))))
                    }
                }
            }
            let _ = i;
            Ok(())
        }
    }

    enum RefKind {
        Char(Option<u32>),
        Entity(usize, usize),
    }

    impl PartialEq for At {
        fn eq(&self, other: &Self) -> bool {
            matches!((self, other), (At::Bad, At::Bad) | (At::Cut, At::Cut))
        }
    }
}
// ============================================================================
// openscap
// ============================================================================

pub mod openscap {
    use super::*;
    use crate::scanutil::open_binary;
    use std::collections::HashSet;

    const TEXT_TAGS: [&str; 15] = [
        "title",
        "severity",
        "target",
        "target-address",
        "fact",
        "fqdn",
        "hostname",
        "ip-address",
        "ip-v4",
        "ip-v6",
        "primary_host_name",
        "ip_address",
        "ident",
        "cve",
        "result",
    ];

    /// `Imports OpenSCAP ARF / XCCDF / OVAL result XML (failed CVE checks).`
    pub struct OpenScapScanner;

    impl Scanner for OpenScapScanner {
        fn name(&self) -> &'static str {
            "openscap"
        }
        fn formats(&self) -> &'static [&'static str] {
            &["arf-xml", "xccdf-results-xml", "oval-results-xml"]
        }
        fn meta(&self) -> PluginMeta {
            PluginMeta {
                name: "openscap",
                module: "app.plugins.scanners.openscap",
                class: "OpenScapScanner",
                doc: "Imports OpenSCAP ARF / XCCDF / OVAL result XML (failed CVE checks).",
            }
        }
        fn parse(&self, path: &Path) -> RecordIter {
            let path = path.to_path_buf();
            Eager::boxed(move || parse_file(&path))
        }
    }

    #[derive(Default)]
    struct Def {
        id: String,
        /// `d["cves"]`: insertion-ordered `{cve: cvss}`.
        cves: Vec<(String, Option<f64>)>,
        pkgs: Vec<(String, String)>,
        refs: Vec<Option<String>>,
        title: Option<String>,
        severity: String,
    }

    struct Rr {
        result: String,
        cves: Vec<String>,
        oval: Vec<String>,
        severity: String,
    }

    #[derive(Default)]
    struct State {
        defs: HashMap<String, Def>,
        def_results: Vec<(String, String)>,
        rule_results: Vec<Rr>,
        host: HostRef,
        def: Option<Def>,
        rr: Option<Rr>,
        text: Option<String>,
        tag: Option<String>,
        attrs: Option<HashMap<String, String>>,
        in_results: bool,
        fact: Option<String>,
        saw_scap: bool,
    }

    fn local(name: &str) -> &str {
        name.rsplit(' ').next().unwrap_or(name)
    }

    fn attr<'a>(attrs: &'a [(String, String)], k: &str) -> Option<&'a str> {
        attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    /// `_LEAD_FLOAT.match(text)`: `^\s*(\d+(?:\.\d+)?)`.
    fn lead_float(text: &str) -> Option<String> {
        let c: Vec<char> = text.chars().collect();
        let dec = |ch: char| crate::vercmp::decimal_value(ch).is_some();
        let mut i = 0;
        while i < c.len() && is_space(c[i]) {
            i += 1;
        }
        let s = i;
        while i < c.len() && dec(c[i]) {
            i += 1;
        }
        if i == s {
            return None;
        }
        if i + 1 < c.len() && c[i] == '.' && dec(c[i + 1]) {
            i += 1;
            while i < c.len() && dec(c[i]) {
                i += 1;
            }
        }
        Some(c[s..i].iter().collect())
    }

    impl crate::scanners::xml::Handler for State {
        fn start(&mut self, name: &str, attrs: &[(String, String)]) -> Result<(), ScanFail> {
            let loc = local(name);
            if matches!(
                loc,
                "oval_definitions"
                    | "oval_results"
                    | "Benchmark"
                    | "TestResult"
                    | "asset-report-collection"
                    | "data-stream-collection"
            ) {
                self.saw_scap = true;
            }
            if loc == "results" {
                self.in_results = true;
            }
            if loc == "definition" {
                if let Some(id) = attr(attrs, "definition_id") {
                    let r = attr(attrs, "result").unwrap_or("").to_lowercase();
                    match self.def_results.iter_mut().find(|(k, _)| k == id) {
                        Some(e) => e.1 = r,
                        None => self.def_results.push((id.to_string(), r)),
                    }
                } else if let (Some(id), false) = (attr(attrs, "id"), self.in_results) {
                    self.def = Some(Def {
                        id: id.to_string(),
                        ..Def::default()
                    });
                }
                return Ok(());
            }
            if loc == "rule-result" {
                self.rr = Some(Rr {
                    result: String::new(),
                    cves: Vec::new(),
                    oval: Vec::new(),
                    severity: attr(attrs, "severity").unwrap_or("").to_string(),
                });
                return Ok(());
            }
            if let Some(d) = self.def.as_mut() {
                if loc == "reference" {
                    if attr(attrs, "source").unwrap_or("").to_uppercase() == "CVE" {
                        if let Some(c) = cve_str(attr(attrs, "ref_id").unwrap_or("")) {
                            if !d.cves.iter().any(|(k, _)| *k == c) {
                                d.cves.push((c, None));
                            }
                        }
                    }
                    d.refs.push(attr(attrs, "ref_url").map(str::to_string));
                } else if loc == "criterion" {
                    if let Some(hit) = native::oval_criterion(attr(attrs, "comment").unwrap_or("")) {
                        if !d.pkgs.contains(&hit) {
                            d.pkgs.push(hit);
                        }
                    }
                } else if loc == "cve" {
                    self.attrs = Some(attrs.iter().cloned().collect());
                    d.refs.push(attr(attrs, "href").map(str::to_string));
                }
            }
            if let (Some(rr), "check-content-ref") = (self.rr.as_mut(), loc) {
                if let Some(n) = attr(attrs, "name").filter(|n| !n.is_empty()) {
                    rr.oval.push(n.to_string());
                }
            }
            if loc == "fact" {
                self.fact = Some(attr(attrs, "name").unwrap_or("").to_string());
            }
            if loc == "ident" {
                self.attrs = Some(attrs.iter().cloned().collect());
            }
            if TEXT_TAGS.contains(&loc) {
                self.tag = Some(loc.to_string());
                self.text = Some(String::new());
            }
            Ok(())
        }

        fn chars(&mut self, data: &str) {
            if let Some(t) = self.text.as_mut() {
                t.push_str(data);
            }
        }

        fn end(&mut self, name: &str) -> Result<(), ScanFail> {
            let loc = local(name);
            if self.tag.as_deref() == Some(loc) && self.text.is_some() {
                let val = py_strip(&self.text.take().unwrap_or_default()).to_string();
                self.tag = None;
                if let Some(d) = self.def.as_mut() {
                    if loc == "title" && d.title.is_none() {
                        d.title = Some(head_chars(&val, 1000));
                    } else if loc == "severity" {
                        d.severity = head_chars(&val, 32);
                    } else if loc == "cve" {
                        if let Some(c) = cve_str(&val) {
                            let a = self.attrs.clone().unwrap_or_default();
                            let raw = [a.get("cvss3"), a.get("cvss_score")]
                                .into_iter()
                                .flatten()
                                .find(|v| !v.is_empty())
                                .cloned()
                                .unwrap_or_default();
                            let m = lead_float(&raw).and_then(|t| crate::risk::py_float_str(&t).and_then(clean_cvss));
                            let have = lead_float(&raw).is_some();
                            match d.cves.iter_mut().find(|(k, _)| *k == c) {
                                Some(e) => {
                                    if have {
                                        e.1 = m;
                                    }
                                }
                                None => d.cves.push((c, if have { m } else { None })),
                            }
                        }
                    }
                } else if let Some(rr) = self.rr.as_mut() {
                    if loc == "ident" {
                        if let Some(c) = cve_str(&val) {
                            if !rr.cves.contains(&c) {
                                rr.cves.push(c);
                            }
                        }
                    }
                }
                if let (true, Some(rr)) = (loc == "result", self.rr.as_mut()) {
                    rr.result = val.to_lowercase();
                }
                let h = &mut self.host;
                if matches!(loc, "target" | "hostname" | "primary_host_name") && !val.is_empty() && h.hostname.is_empty() {
                    h.hostname = head_chars(&val, 255);
                } else if loc == "fqdn" && !val.is_empty() && h.fqdn.is_empty() {
                    h.fqdn = head_chars(&val, 255);
                } else if loc == "fact"
                    && self.fact.as_deref().unwrap_or("").contains("fqdn")
                    && !val.is_empty()
                    && h.fqdn.is_empty()
                {
                    h.fqdn = head_chars(&val, 255);
                } else if matches!(loc, "target-address" | "ip-address" | "ip-v4" | "ip_address")
                    && !val.is_empty()
                    && h.ip.is_empty()
                    && !["127.", "::1", "0:0:0:0:0:0:0:1"].iter().any(|p| val.starts_with(p))
                {
                    h.ip = head_chars(&val, 64);
                }
            }
            if loc == "definition" && self.def.is_some() {
                if let Some(d) = self.def.take() {
                    self.defs.insert(d.id.clone(), d);
                }
            } else if loc == "rule-result" && self.rr.is_some() {
                if let Some(rr) = self.rr.take() {
                    if rr.result == "fail" && (!rr.cves.is_empty() || !rr.oval.is_empty()) {
                        self.rule_results.push(rr);
                    }
                }
            } else if loc == "results" {
                self.in_results = false;
            }
            Ok(())
        }

        fn deny_declaration(&mut self) -> Result<(), ScanFail> {
            Err(ScanFail::parse(
                "DOCTYPE/entity declarations are not allowed in result files",
            ))
        }
    }

    fn emit(
        out: &mut Vec<ScanRecord>,
        seen: &mut HashSet<(String, String)>,
        host: &HostRef,
        d: Option<&Def>,
        cves: &[String],
        severity: &str,
    ) {
        let pkgs: Vec<(String, String)> = match d {
            Some(d) if !d.pkgs.is_empty() => d.pkgs.clone(),
            _ => vec![(String::new(), String::new())],
        };
        let refs = safe_urls(
            d.map(|d| d.refs.iter().map(|r| r.as_deref()).collect::<Vec<_>>())
                .unwrap_or_default(),
        );
        for c in cves {
            let cvss = d.and_then(|d| d.cves.iter().find(|(k, _)| k == c).and_then(|(_, v)| *v));
            for (pkg, fixed) in &pkgs {
                if !seen.insert((c.clone(), pkg.clone())) {
                    continue;
                }
                out.push(ScanRecord {
                    host: host.clone(),
                    cve_id: c.clone(),
                    package: clip_str(pkg, 255),
                    installed_version: String::new(),
                    fixed_version: if fixed.is_empty() {
                        None
                    } else {
                        nonempty(clip_str(fixed, 255))
                    },
                    severity: match d {
                        Some(d) if !d.severity.is_empty() => d.severity.clone(),
                        _ => severity.to_string(),
                    },
                    cvss,
                    summary: d.and_then(|d| d.title.clone()),
                    references: refs.clone(),
                });
            }
        }
    }

    fn parse_file(path: &Path) -> R<Vec<ScanRecord>> {
        if !sniff(path, 4096)?.starts_with('<') {
            return Err(ScanFail::parse("not an OpenSCAP result (expected XML)"));
        }
        let mut st = State::default();
        let src = match open_binary(path) {
            Ok(f) => f,
            Err(e) => {
                let (_, m) = io_exc(&e);
                return Err(ScanFail::parse(format!("cannot read the uploaded file ({m})")));
            }
        };
        match crate::scanners::xml::parse(src, &mut st) {
            Ok(()) => {}
            Err(crate::scanners::xml::XmlFail::Expat(m)) => {
                return Err(ScanFail::parse(format!("malformed XML ({m})")));
            }
            Err(crate::scanners::xml::XmlFail::Handler(f)) => return Err(f),
            Err(crate::scanners::xml::XmlFail::Io(f)) => {
                return Err(match f {
                    ScanFail::Py { ty, msg } if ty != "error" => {
                        ScanFail::parse(format!("cannot read the uploaded file ({msg})"))
                    }
                    other => other,
                });
            }
        }
        if !st.saw_scap {
            return Err(ScanFail::parse(
                "not an OpenSCAP result: no ARF, XCCDF or OVAL root element",
            ));
        }
        let mut out = Vec::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();
        let host = st.host.clone();
        for (def_id, result) in &st.def_results {
            if result != "true" {
                continue;
            }
            if let Some(d) = st.defs.get(def_id) {
                if !d.cves.is_empty() {
                    let cves: Vec<String> = d.cves.iter().map(|(k, _)| k.clone()).collect();
                    emit(&mut out, &mut seen, &host, Some(d), &cves, "");
                }
            }
        }
        for rr in &st.rule_results {
            let linked: Vec<&Def> = rr.oval.iter().filter_map(|o| st.defs.get(o)).collect();
            if !linked.is_empty() {
                for d in linked {
                    let cves: Vec<String> = if rr.cves.is_empty() {
                        d.cves.iter().map(|(k, _)| k.clone()).collect()
                    } else {
                        rr.cves.clone()
                    };
                    emit(&mut out, &mut seen, &host, Some(d), &cves, &rr.severity);
                }
            } else if !rr.cves.is_empty() {
                emit(&mut out, &mut seen, &host, None, &rr.cves, &rr.severity);
            }
        }
        Ok(out)
    }
}

// ============================================================================
// registry
// ============================================================================

/// The scanner plugins Python's `discover_plugins("app.plugins.scanners", VulnScanner)`
/// finds, compiled in. Insertion order is Python's: modules in `pkgutil.iter_modules`
/// (alphabetical) order.
pub struct Registry {
    items: Vec<Box<dyn Scanner>>,
}

impl Registry {
    pub fn get(&self, name: &str) -> Option<&dyn Scanner> {
        self.items.iter().find(|s| s.name() == name).map(|b| b.as_ref())
    }

    /// Registry iteration order (`registry().items()`).
    pub fn iter(&self) -> impl Iterator<Item = &dyn Scanner> {
        self.items.iter().map(|b| b.as_ref())
    }

    /// `sorted(reg, key=lambda n: (reg[n].kind != "builtin", n))` as `GET /scanners` lists.
    pub fn listing(&self) -> Vec<&dyn Scanner> {
        let mut v: Vec<&dyn Scanner> = self.iter().collect();
        v.sort_by(|a, b| {
            (a.kind() != "builtin", a.name()).cmp(&(b.kind() != "builtin", b.name()))
        });
        v
    }

    /// `sorted(n for n, p in reg.items() if p.accepts_upload)`.
    pub fn upload_names(&self) -> Vec<&'static str> {
        let mut v: Vec<&'static str> = self
            .iter()
            .filter(|s| s.accepts_upload())
            .map(|s| s.name())
            .collect();
        v.sort_unstable();
        v
    }

    pub fn metas(&self) -> Vec<PluginMeta> {
        self.iter().map(|s| s.meta()).collect()
    }

    /// `describe_plugins("scanners", registry(), "posture-service")`: the body of
    /// `/api/v1/internal/plugins` is `{"plugins": <this>}`.
    pub fn describe(&self) -> Vec<Value> {
        crate::pluginbase::describe_plugins("scanners", &self.metas(), "posture-service")
    }
}

/// `scanning.registry()`.
pub fn registry() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(|| Registry {
        items: vec![
            Box::new(generic::GenericScanner),
            Box::new(native::NativeScanner),
            Box::new(openscap::OpenScapScanner),
            Box::new(vuls::VulsScanner),
        ],
    })
}
