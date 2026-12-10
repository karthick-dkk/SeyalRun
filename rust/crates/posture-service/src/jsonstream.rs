//! Incremental JSON reading for large scanner reports (port of `app/jsonstream.py`).
//!
//! `Lazy` walks the outer structure itself and decodes only one member at a time
//! (bounded by `max_value` characters), so a 50 MB `scannedCves` object is
//! processed one CVE at a time.
//!
//! Python drives this with generators (`for key in lz.members():`); here the
//! generators are explicit state machines, [`Members`] and [`Items`], which are
//! handed the `Lazy` on every step:
//!
//! ```ignore
//! let mut m = lz.members();
//! while let Some(key) = m.next(&mut lz)? {
//!     // the caller MUST consume the value: lz.value() / lz.skip() / nested members()
//!     lz.skip()?;
//! }
//! ```
//!
//! Positions and limits are counted in characters, exactly as in Python.
//!
//! KNOWN-DIFF: `NaN` / `Infinity` / `-Infinity` (accepted by Python's decoder) decode
//! to JSON `null` because `serde_json::Value` cannot hold them.

use crate::pyval::py_repr;
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::fmt;
use std::io::Read;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonStreamError(pub String);

impl fmt::Display for JsonStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JsonStreamError {}

type Res<T> = Result<T, JsonStreamError>;

fn jerr<T>(msg: impl Into<String>) -> Res<T> {
    Err(JsonStreamError(msg.into()))
}

/// A text stream: `read_chars(n)` appends up to `n` characters to `out` and appends
/// fewer than `n` only at end of input (Python's `fp.read(n)`).
pub trait CharSource {
    fn read_chars(&mut self, n: usize, out: &mut Vec<char>) -> Res<()>;
}

/// An in-memory text.
pub struct StrSource {
    chars: Vec<char>,
    at: usize,
}

impl StrSource {
    pub fn new(s: &str) -> Self {
        Self {
            chars: s.chars().collect(),
            at: 0,
        }
    }
}

impl CharSource for StrSource {
    fn read_chars(&mut self, n: usize, out: &mut Vec<char>) -> Res<()> {
        let end = (self.at + n).min(self.chars.len());
        out.extend_from_slice(&self.chars[self.at..end]);
        self.at = end;
        Ok(())
    }
}

/// UTF-8 text from a byte stream (decoding errors surface as Python's
/// `UnicodeDecodeError` text; the position is absolute rather than per chunk).
pub struct Utf8Source<R: Read> {
    r: R,
    pending: Vec<u8>,
    ready: VecDeque<char>,
    eof: bool,
    consumed: u64,
}

impl<R: Read> Utf8Source<R> {
    pub fn new(r: R) -> Self {
        Self {
            r,
            pending: Vec::new(),
            ready: VecDeque::new(),
            eof: false,
            consumed: 0,
        }
    }

    fn pump(&mut self, want_chars: usize) -> Res<()> {
        let want = want_chars.clamp(4096, 8 << 20);
        let mut buf = vec![0u8; want];
        let n = loop {
            match self.r.read(&mut buf) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return jerr(format!("OSError: {e}")),
            }
        };
        if n == 0 {
            self.eof = true;
            if !self.pending.is_empty() {
                let at = self.consumed;
                let first = self.pending[0];
                let len = self.pending.len();
                let range = if len == 1 {
                    format!("byte 0x{first:02x} in position {at}")
                } else {
                    format!("bytes in position {at}-{}", at + len as u64 - 1)
                };
                return jerr(format!(
                    "UnicodeDecodeError: 'utf-8' codec can't decode {range}: unexpected end of data"
                ));
            }
            return Ok(());
        }
        self.pending.extend_from_slice(&buf[..n]);
        match std::str::from_utf8(&self.pending) {
            Ok(s) => {
                self.ready.extend(s.chars());
                self.consumed += self.pending.len() as u64;
                self.pending.clear();
            }
            Err(e) => {
                let upto = e.valid_up_to();
                // SAFETY-free: the prefix is valid by construction.
                let head = std::str::from_utf8(&self.pending[..upto]).unwrap_or("");
                self.ready.extend(head.chars());
                match e.error_len() {
                    None => {
                        // incomplete sequence at the end: wait for more bytes
                        self.consumed += upto as u64;
                        self.pending.drain(..upto);
                    }
                    Some(len) => {
                        let at = self.consumed + upto as u64;
                        let b = self.pending[upto];
                        let reason = if (0x80..=0xC1).contains(&b) || b >= 0xF5 {
                            "invalid start byte"
                        } else {
                            "invalid continuation byte"
                        };
                        let range = if len == 1 {
                            format!("byte 0x{b:02x} in position {at}")
                        } else {
                            format!("bytes in position {at}-{}", at + len as u64 - 1)
                        };
                        return jerr(format!(
                            "UnicodeDecodeError: 'utf-8' codec can't decode {range}: {reason}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

impl<R: Read> CharSource for Utf8Source<R> {
    fn read_chars(&mut self, n: usize, out: &mut Vec<char>) -> Res<()> {
        while self.ready.len() < n && !self.eof {
            self.pump(n - self.ready.len())?;
        }
        let take = n.min(self.ready.len());
        out.extend(self.ready.drain(..take));
        Ok(())
    }
}

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

pub struct Lazy<S: CharSource> {
    fp: S,
    buf: Vec<char>,
    pos: usize,
    eof: bool,
    max_value: usize,
    chunk: usize,
}

impl<R: Read> Lazy<Utf8Source<R>> {
    /// `Lazy(fp)` over a UTF-8 byte stream with the default limits.
    pub fn from_reader(r: R) -> Self {
        Lazy::new(Utf8Source::new(r))
    }
}

impl Lazy<StrSource> {
    pub fn from_str(s: &str) -> Self {
        Lazy::new(StrSource::new(s))
    }
}

impl<S: CharSource> Lazy<S> {
    pub fn new(fp: S) -> Self {
        Self::with_limits(fp, 32 * 1024 * 1024, 256 * 1024)
    }

    pub fn with_limits(fp: S, max_value: usize, chunk: usize) -> Self {
        Self {
            fp,
            buf: Vec::new(),
            pos: 0,
            eof: false,
            max_value,
            chunk,
        }
    }

    // ── buffer ───────────────────────────────────────────────────────────────
    fn fill(&mut self, want: usize) -> Res<bool> {
        if self.eof {
            return Ok(false);
        }
        let mut data = Vec::new();
        self.fp.read_chars(self.chunk.max(want), &mut data)?;
        if data.is_empty() {
            self.eof = true;
            return Ok(false);
        }
        let start = self.pos.min(self.buf.len());
        self.buf.drain(..start);
        self.pos = 0;
        self.buf.extend(data);
        Ok(true)
    }

    /// Next non-whitespace character without consuming it; `None` at end of input.
    pub fn peek(&mut self) -> Res<Option<char>> {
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

    fn expect(&mut self, ch: char) -> Res<()> {
        let got = self.peek()?;
        if got != Some(ch) {
            return jerr(format!(
                "expected {}, found {}",
                py_repr(&Value::String(ch.to_string())),
                Self::found(got)
            ));
        }
        self.pos += 1;
        Ok(())
    }

    // ── values ───────────────────────────────────────────────────────────────
    /// Decode and return the next JSON value.
    pub fn value(&mut self) -> Res<Value> {
        self.peek()?;
        loop {
            match raw_decode(&self.buf, self.pos) {
                Err(msg) => {
                    if self.eof {
                        return jerr(format!("invalid JSON: {msg}"));
                    }
                    if self.buf.len().saturating_sub(self.pos) > self.max_value {
                        return jerr(format!(
                            "a single JSON value exceeds {} bytes",
                            self.max_value
                        ));
                    }
                    // Double the window each time so a big value costs log(n) retries.
                    self.fill(self.buf.len().saturating_sub(self.pos))?;
                }
                Ok((val, end)) => {
                    // A number (or literal) that ends exactly at the buffer edge may be
                    // truncated ("12" + "34"): read on before trusting it.
                    if end >= self.buf.len()
                        && !self.eof
                        && !matches!(val, Value::Object(_) | Value::Array(_) | Value::String(_))
                        && self.fill(0)?
                    {
                        continue;
                    }
                    self.pos = end;
                    return Ok(val);
                }
            }
        }
    }

    /// Consume the next value without keeping it.
    pub fn skip(&mut self) -> Res<()> {
        match self.peek()? {
            Some('{') => {
                let mut m = self.members();
                while m.next(self)?.is_some() {
                    self.skip()?;
                }
            }
            Some('[') => {
                let mut it = self.items();
                while it.next(self)?.is_some() {
                    self.skip()?;
                }
            }
            _ => {
                self.value()?;
            }
        }
        Ok(())
    }

    /// `for key in lz.members():`
    pub fn members(&self) -> Members {
        Members { state: St::Fresh }
    }

    /// `for n in lz.items():`
    pub fn items(&self) -> Items {
        Items {
            state: St::Fresh,
            n: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Fresh,
    Running,
    Done,
}

/// The keys of the current object; the caller consumes each value before the next call.
pub struct Members {
    state: St,
}

impl Members {
    pub fn next<S: CharSource>(&mut self, lz: &mut Lazy<S>) -> Res<Option<String>> {
        let r = self.step(lz);
        if !matches!(r, Ok(Some(_))) {
            self.state = St::Done;
        }
        r
    }

    fn step<S: CharSource>(&mut self, lz: &mut Lazy<S>) -> Res<Option<String>> {
        match self.state {
            St::Done => return Ok(None),
            St::Fresh => {
                lz.expect('{')?;
                if lz.peek()? == Some('}') {
                    lz.pos += 1;
                    return Ok(None);
                }
            }
            St::Running => {
                let ch = lz.peek()?;
                lz.pos += 1;
                if ch == Some('}') {
                    return Ok(None);
                }
                if ch != Some(',') {
                    return jerr(format!(
                        "expected ',' or '}}', found {}",
                        Lazy::<S>::found(ch)
                    ));
                }
            }
        }
        let key = lz.value()?;
        let Value::String(key) = key else {
            return jerr("object key is not a string");
        };
        lz.expect(':')?;
        self.state = St::Running;
        Ok(Some(key))
    }
}

/// The element indexes of the current array; the caller consumes each element.
pub struct Items {
    state: St,
    n: usize,
}

impl Items {
    pub fn next<S: CharSource>(&mut self, lz: &mut Lazy<S>) -> Res<Option<usize>> {
        let r = self.step(lz);
        if !matches!(r, Ok(Some(_))) {
            self.state = St::Done;
        }
        r
    }

    fn step<S: CharSource>(&mut self, lz: &mut Lazy<S>) -> Res<Option<usize>> {
        match self.state {
            St::Done => return Ok(None),
            St::Fresh => {
                lz.expect('[')?;
                if lz.peek()? == Some(']') {
                    lz.pos += 1;
                    return Ok(None);
                }
            }
            St::Running => {
                let ch = lz.peek()?;
                lz.pos += 1;
                if ch == Some(']') {
                    return Ok(None);
                }
                if ch != Some(',') {
                    return jerr(format!(
                        "expected ',' or ']', found {}",
                        Lazy::<S>::found(ch)
                    ));
                }
            }
        }
        self.state = St::Running;
        let n = self.n;
        self.n += 1;
        Ok(Some(n))
    }
}

// ── json.JSONDecoder().raw_decode over a character buffer ─────────────────────

/// `JSONDecoder().raw_decode(s, idx)`: the value starting at `idx` (no leading
/// whitespace skipping) and the index just past it; `Err` is `JSONDecodeError.msg`.
fn raw_decode(s: &[char], idx: usize) -> Result<(Value, usize), &'static str> {
    Scan { s }.value(idx, 0).map_err(|e| e.0)
}

struct Scan<'a> {
    s: &'a [char],
}

struct E(&'static str);

type R<T> = Result<T, E>;

const MAX_DEPTH: usize = 900;

impl Scan<'_> {
    fn at(&self, i: usize) -> Option<char> {
        self.s.get(i).copied()
    }

    fn skip(&self, mut i: usize) -> usize {
        while self.at(i).is_some_and(is_ws) {
            i += 1;
        }
        i
    }

    fn lit(&self, i: usize, w: &str) -> bool {
        w.chars().enumerate().all(|(k, c)| self.at(i + k) == Some(c))
    }

    fn value(&self, i: usize, depth: usize) -> R<(Value, usize)> {
        if depth > MAX_DEPTH {
            return Err(E("Expecting value"));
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
            Some('N') if self.lit(i, "NaN") => Ok((Value::Null, i + 3)),
            Some('I') if self.lit(i, "Infinity") => Ok((Value::Null, i + 8)),
            Some('-') if self.lit(i, "-Infinity") => Ok((Value::Null, i + 9)),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(i),
            _ => Err(E("Expecting value")),
        }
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
                    i += 1;
                }
            }
            _ => return Err(E("Expecting value")),
        }
        if self.at(i) == Some('.') && self.at(i + 1).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
            while self.at(i).is_some_and(|c| c.is_ascii_digit()) {
                i += 1;
            }
        }
        if matches!(self.at(i), Some('e' | 'E')) {
            let mut j = i + 1;
            if matches!(self.at(j), Some('+' | '-')) {
                j += 1;
            }
            if self.at(j).is_some_and(|c| c.is_ascii_digit()) {
                while self.at(j).is_some_and(|c| c.is_ascii_digit()) {
                    j += 1;
                }
                i = j;
            }
        }
        let text: String = self.s[start..i].iter().collect();
        match serde_json::from_str::<Value>(&text) {
            Ok(v @ Value::Number(_)) => Ok((v, i)),
            // a float literal too large for f64 is `inf` in Python; Value cannot hold it
            _ => Ok((Value::Null, i)),
        }
    }

    /// `i` is just past the opening quote.
    fn string(&self, i: usize) -> R<(String, usize)> {
        let mut out = String::new();
        let mut i = i;
        loop {
            let Some(c) = self.at(i) else {
                return Err(E("Unterminated string starting at"));
            };
            match c {
                '"' => return Ok((out, i + 1)),
                '\\' => {
                    let Some(e) = self.at(i + 1) else {
                        return Err(E("Unterminated string starting at"));
                    };
                    match e {
                        '"' | '\\' | '/' => out.push(e),
                        'b' => out.push('\u{08}'),
                        'f' => out.push('\u{0c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let (mut cp, mut next) = self.hex4(i + 2)?;
                            if (0xD800..0xDC00).contains(&cp)
                                && self.at(next) == Some('\\')
                                && self.at(next + 1) == Some('u')
                            {
                                if let Ok((lo, n2)) = self.hex4(next + 2) {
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
                        _ => return Err(E("Invalid \\escape")),
                    }
                    i += 2;
                }
                c if (c as u32) < 0x20 => return Err(E("Invalid control character at")),
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
    }

    fn hex4(&self, at: usize) -> R<(u32, usize)> {
        let mut v = 0u32;
        for k in 0..4 {
            match self.at(at + k).and_then(|c| c.to_digit(16)) {
                Some(d) => v = v * 16 + d,
                None => return Err(E("Invalid \\uXXXX escape")),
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
            _ => return Err(E("Expecting property name enclosed in double quotes")),
        }
        i += 1;
        loop {
            let (key, e) = self.string(i)?;
            i = self.skip(e);
            if self.at(i) != Some(':') {
                return Err(E("Expecting ':' delimiter"));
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
                _ => return Err(E("Expecting ',' delimiter")),
            }
            i = self.skip(i);
            let nc = self.at(i);
            i += 1;
            if nc != Some('"') {
                return Err(E("Expecting property name enclosed in double quotes"));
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
                _ => return Err(E("Expecting ',' delimiter")),
            }
            i = self.skip(i);
        }
        Ok((Value::Array(out), i))
    }
}
