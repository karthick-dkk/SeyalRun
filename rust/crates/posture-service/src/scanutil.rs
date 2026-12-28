//! Small helpers shared by the scanner plugins (port of `app/scanutil.py`): CVE id
//! recognition, clipping, and the file readers (`gzip` detected by magic bytes, a strict
//! UTF-8 text stream shaped like Python's `TextIOWrapper(utf-8-sig, newline="")`).
//!
//! KNOWN-DIFF: `\d` in the CVE patterns follows Unicode 15.0 decimal digits (CPython
//! 3.12); text that is not valid deflate data is reported as [`ScanFail::Unhandled`]
//! (Python raises `zlib.error`, which nothing catches, so the wording never reaches a
//! user either way).

use crate::pluginbase::{ScanFail, ScanParseError};
use crate::pystr::lstrip;
use crate::pyval::{py_str, py_strip, truthy};
use crate::vercmp::decimal_value;
use flate2::{Crc, Decompress, FlushDecompress, Status};
use serde_json::Value;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

fn is_dec(c: char) -> bool {
    decimal_value(c).is_some()
}

/// `^CVE-\d{4}-\d{4,}$` (after upper-casing; `$` also accepts one trailing newline, which
/// `strip()` has already removed).
fn is_cve(s: &str) -> bool {
    let c: Vec<char> = s.chars().collect();
    c.len() >= 13
        && c[..4] == ['C', 'V', 'E', '-']
        && c[4..8].iter().all(|&d| is_dec(d))
        && c[8] == '-'
        && c[9..].iter().all(|&d| is_dec(d))
}

/// `cve(value)` for a string.
pub fn cve_str(value: &str) -> Option<String> {
    let v = py_strip(value).to_uppercase();
    is_cve(&v).then_some(v)
}

/// `cve(value)` for any decoded JSON value (`str(value or "")`).
pub fn cve_value(value: &Value) -> Option<String> {
    cve_str(&value_or_empty(value))
}

/// `str(value or "")`.
pub fn value_or_empty(value: &Value) -> String {
    if truthy(value) {
        py_str(value)
    } else {
        String::new()
    }
}

/// `find_cves(text)`: every `CVE-\d{4}-\d{4,}` (case-insensitive), upper-cased, first
/// occurrence order, de-duplicated.
pub fn find_cves(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i + 13 <= c.len() {
        let head = [c[i], c[i + 1], c[i + 2], c[i + 3]];
        let is_head = head[0].eq_ignore_ascii_case(&'c')
            && head[1].eq_ignore_ascii_case(&'v')
            && head[2].eq_ignore_ascii_case(&'e')
            && head[3] == '-';
        if is_head
            && c[i + 4..i + 8].iter().all(|&d| is_dec(d))
            && c[i + 8] == '-'
            && c.get(i + 9..i + 13).is_some_and(|s| s.iter().all(|&d| is_dec(d)))
        {
            let mut end = i + 13;
            while end < c.len() && is_dec(c[end]) {
                end += 1;
            }
            let m: String = c[i..end].iter().collect::<String>().to_uppercase();
            if !out.contains(&m) {
                out.push(m);
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// `VULN_ID_RE`: `^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9:._\-]{1,60}$` (`$` also before a final
/// newline).
pub fn vuln_id_ok(s: &str) -> bool {
    let s = s.strip_suffix('\n').unwrap_or(s);
    let Some((head, tail)) = s.split_once('-') else {
        return false;
    };
    // The first '-' ends the head: the head class excludes '-', the tail class includes it,
    // so the split is unambiguous.
    let h = head.as_bytes();
    (2..=16).contains(&h.len())
        && h[0].is_ascii_uppercase()
        && h[1..].iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && (1..=60).contains(&tail.len())
        && tail
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
}

/// `clip(value, n)` for a string: `str(value).strip()[:n]`.
pub fn clip_str(value: &str, n: usize) -> String {
    py_strip(value).chars().take(n).collect()
}

/// `clip(value, n)` for any decoded JSON value (`None` -> "").
pub fn clip(value: &Value, n: usize) -> String {
    match value {
        Value::Null => String::new(),
        v => clip_str(&py_str(v), n),
    }
}

/// `s[:n]` by characters.
pub fn head_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

// --------------------------------------------------------------------------- gzip

fn bytes_repr(b: &[u8]) -> String {
    let quote = if b.contains(&b'\'') && !b.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut s = String::from("b");
    s.push(quote);
    for &x in b {
        match x {
            b'\\' => s.push_str("\\\\"),
            b'\t' => s.push_str("\\t"),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            x if x as char == quote => {
                s.push('\\');
                s.push(quote);
            }
            0x20..=0x7e => s.push(x as char),
            x => s.push_str(&format!("\\x{x:02x}")),
        }
    }
    s.push(quote);
    s
}

/// An I/O failure carrying the Python exception class and text it stands for.
#[derive(Debug)]
pub struct PyIoError {
    pub ty: &'static str,
    pub msg: String,
}

impl std::fmt::Display for PyIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.ty, self.msg)
    }
}

impl std::error::Error for PyIoError {}

fn py_io(ty: &'static str, msg: impl Into<String>) -> io::Error {
    io::Error::other(PyIoError {
        ty,
        msg: msg.into(),
    })
}

/// The (Python class, `str(exc)`) an I/O error stands for.
pub fn io_exc(e: &io::Error) -> (String, String) {
    if let Some(p) = e.get_ref().and_then(|i| i.downcast_ref::<PyIoError>()) {
        return (p.ty.to_string(), p.msg.clone());
    }
    let ty = match e.kind() {
        io::ErrorKind::NotFound => "FileNotFoundError",
        io::ErrorKind::PermissionDenied => "PermissionError",
        _ => "OSError",
    };
    (ty.to_string(), e.to_string())
}

const EOF_MSG: &str = "Compressed file ended before the end-of-stream marker was reached";

/// `gzip.GzipFile(mode="rb")` as CPython 3.12 implements it: multi-member, zero padding
/// between members, CRC and length checks, and the same exception texts.
struct GzReader<R: Read> {
    src: R,
    inbuf: Vec<u8>,
    ipos: usize,
    raw_eof: bool,
    dec: Option<Decompress>,
    crc: Crc,
    size: u64,
    done: bool,
}

impl<R: Read> GzReader<R> {
    fn new(src: R) -> Self {
        GzReader {
            src,
            inbuf: Vec::new(),
            ipos: 0,
            raw_eof: false,
            dec: None,
            crc: Crc::new(),
            size: 0,
            done: false,
        }
    }

    /// Make sure at least one unread raw byte is buffered; false at end of file.
    fn have_raw(&mut self) -> io::Result<bool> {
        if self.ipos < self.inbuf.len() {
            return Ok(true);
        }
        if self.raw_eof {
            return Ok(false);
        }
        self.inbuf.resize(8192, 0);
        self.ipos = 0;
        let n = loop {
            match self.src.read(&mut self.inbuf) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.inbuf.clear();
                    return Err(e);
                }
            }
        };
        self.inbuf.truncate(n);
        if n == 0 {
            self.raw_eof = true;
        }
        Ok(n > 0)
    }

    /// `fp.read(n)`: up to n bytes (fewer only at end of file).
    fn raw_read(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n && self.have_raw()? {
            let take = (n - out.len()).min(self.inbuf.len() - self.ipos);
            out.extend_from_slice(&self.inbuf[self.ipos..self.ipos + take]);
            self.ipos += take;
        }
        Ok(out)
    }

    fn read_exact_py(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let d = self.raw_read(n)?;
        if d.len() < n {
            return Err(py_io("EOFError", EOF_MSG));
        }
        Ok(d)
    }

    /// `_read_gzip_header`: false when the file ends cleanly between members.
    fn read_header(&mut self) -> io::Result<bool> {
        let magic = self.raw_read(2)?;
        if magic.is_empty() {
            return Ok(false);
        }
        if magic != [0x1f, 0x8b] {
            return Err(py_io(
                "BadGzipFile",
                format!("Not a gzipped file ({})", bytes_repr(&magic)),
            ));
        }
        let h = self.read_exact_py(8)?;
        if h[0] != 8 {
            return Err(py_io("BadGzipFile", "Unknown compression method"));
        }
        let flag = h[1];
        if flag & 4 != 0 {
            let l = self.read_exact_py(2)?;
            let n = usize::from(l[0]) | usize::from(l[1]) << 8;
            self.read_exact_py(n)?;
        }
        for bit in [8u8, 16] {
            if flag & bit != 0 {
                loop {
                    let s = self.raw_read(1)?;
                    if s.is_empty() || s[0] == 0 {
                        break;
                    }
                }
            }
        }
        if flag & 2 != 0 {
            self.read_exact_py(2)?;
        }
        Ok(true)
    }

    fn read_trailer(&mut self) -> io::Result<()> {
        let t = self.read_exact_py(8)?;
        let crc = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
        let isize = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
        if crc != self.crc.sum() {
            return Err(py_io(
                "BadGzipFile",
                format!("CRC check failed {:#x} != {:#x}", crc, self.crc.sum()),
            ));
        }
        if u64::from(isize) != self.size & 0xffff_ffff {
            return Err(py_io("BadGzipFile", "Incorrect length of data produced"));
        }
        // Consume zero padding up to the next member (or the end).
        while self.have_raw()? && self.inbuf[self.ipos] == 0 {
            self.ipos += 1;
        }
        Ok(())
    }
}

impl<R: Read> Read for GzReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.done {
            return Ok(0);
        }
        loop {
            if self.dec.is_none() {
                if !self.read_header()? {
                    self.done = true;
                    return Ok(0);
                }
                self.dec = Some(Decompress::new(false));
                self.crc = Crc::new();
                self.size = 0;
            }
            let have = self.have_raw()?;
            let dec = self.dec.as_mut().expect("member started");
            let (bi, bo) = (dec.total_in(), dec.total_out());
            let input: &[u8] = if have { &self.inbuf[self.ipos..] } else { &[] };
            let st = dec
                .decompress(input, out, FlushDecompress::None)
                .map_err(|e| py_io("error", format!("Error -3 while decompressing data: {e}")))?;
            let used = (dec.total_in() - bi) as usize;
            let made = (dec.total_out() - bo) as usize;
            self.ipos += used;
            self.crc.update(&out[..made]);
            self.size += made as u64;
            if st == Status::StreamEnd {
                self.dec = None;
                self.read_trailer()?;
                if made > 0 {
                    return Ok(made);
                }
                continue;
            }
            if made > 0 {
                return Ok(made);
            }
            if !have && used == 0 {
                return Err(py_io("EOFError", EOF_MSG));
            }
        }
    }
}

/// `open_binary`: the upload, gunzipped when it starts with the gzip magic.
pub fn open_binary(path: &Path) -> io::Result<Box<dyn Read + Send>> {
    let mut f = File::open(path).map_err(|e| {
        let p = path.display();
        match e.kind() {
            io::ErrorKind::NotFound => py_io(
                "FileNotFoundError",
                format!("[Errno 2] No such file or directory: '{p}'"),
            ),
            io::ErrorKind::PermissionDenied => {
                py_io("PermissionError", format!("[Errno 13] Permission denied: '{p}'"))
            }
            _ => e,
        }
    })?;
    let mut head = [0u8; 2];
    let mut n = 0;
    while n < 2 {
        let k = f.read(&mut head[n..])?;
        if k == 0 {
            break;
        }
        n += k;
    }
    let mut f = File::open(path)?;
    if n == 2 && head == [0x1f, 0x8b] {
        Ok(Box::new(GzReader::new(io::BufReader::new(f))))
    } else {
        let _ = &mut f;
        Ok(Box::new(f))
    }
}

// ------------------------------------------------------------------------- text

/// A failure while reading text.
#[derive(Debug)]
pub enum TextErr {
    /// `UnicodeDecodeError` (invalid UTF-8 anywhere in the chunk being decoded).
    Decode,
    Io(io::Error),
}

impl From<io::Error> for TextErr {
    fn from(e: io::Error) -> Self {
        TextErr::Io(e)
    }
}

/// `io.TextIOWrapper(open_binary(path), encoding="utf-8-sig", errors="strict",
/// newline="")` with the same chunking: bytes are decoded 8192 at a time (or as many as a
/// `read(n)` asks for), so an invalid byte is reported when its chunk is read, not
/// earlier or later.
pub struct TextReader {
    src: Box<dyn Read + Send>,
    pending: Vec<u8>,
    chars: VecDeque<char>,
    eof: bool,
    started: bool,
    b2c: f64,
}

impl TextReader {
    pub fn new(src: Box<dyn Read + Send>) -> Self {
        TextReader {
            src,
            pending: Vec::new(),
            chars: VecDeque::new(),
            eof: false,
            started: false,
            b2c: 0.0,
        }
    }

    /// Read one chunk of at least `max(8192, size_hint * ratio)` bytes (fewer at the end
    /// of the stream) and decode it. False when the stream is exhausted.
    fn read_chunk(&mut self, size_hint: usize) -> Result<bool, TextErr> {
        if self.eof {
            return Ok(false);
        }
        let hint = if size_hint > 0 {
            (self.b2c.max(1.0) * size_hint as f64) as usize
        } else {
            0
        };
        let want = hint.max(8192);
        let mut buf = vec![0u8; want];
        let mut n = 0;
        while n < want {
            match self.src.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(TextErr::Io(e)),
            }
        }
        buf.truncate(n);
        let at_eof = n < want;
        let mut bytes = std::mem::take(&mut self.pending);
        bytes.extend_from_slice(&buf);
        if !self.started && !bytes.is_empty() {
            self.started = true;
            if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
                bytes.drain(..3);
            }
        }
        let text_len;
        match std::str::from_utf8(&bytes) {
            Ok(s) => {
                text_len = s.chars().count();
                self.chars.extend(s.chars());
            }
            Err(e) => {
                if e.error_len().is_some() || at_eof {
                    return Err(TextErr::Decode);
                }
                let (ok, rest) = bytes.split_at(e.valid_up_to());
                let s = std::str::from_utf8(ok).map_err(|_| TextErr::Decode)?;
                text_len = s.chars().count();
                self.chars.extend(s.chars());
                self.pending = rest.to_vec();
            }
        }
        if at_eof {
            self.eof = true;
        }
        if n > 0 && text_len > 0 {
            self.b2c = n as f64 / text_len as f64;
        }
        Ok(n > 0 || !self.chars.is_empty())
    }

    /// `fp.read(n)`: exactly `n` characters unless the stream ends first; empty at the end.
    pub fn read(&mut self, n: usize) -> Result<Vec<char>, TextErr> {
        while self.chars.len() < n {
            let remaining = n - self.chars.len();
            if !self.read_chunk(remaining)? {
                break;
            }
        }
        let k = n.min(self.chars.len());
        Ok(self.chars.drain(..k).collect())
    }

    /// `fp.readline()` with `newline=""`: the next line including its terminator
    /// (`\n`, `\r` or `\r\n`); `None` at the end of the stream.
    pub fn readline(&mut self) -> Result<Option<String>, TextErr> {
        let mut scanned = 0;
        loop {
            while scanned < self.chars.len() {
                let c = self.chars[scanned];
                if c == '\n' {
                    return Ok(Some(self.take(scanned + 1)));
                }
                if c == '\r' {
                    if scanned + 1 < self.chars.len() {
                        let k = if self.chars[scanned + 1] == '\n' { 2 } else { 1 };
                        return Ok(Some(self.take(scanned + k)));
                    }
                    break; // need to see what follows the '\r'
                }
                scanned += 1;
            }
            if !self.read_chunk(0)? {
                if self.chars.is_empty() {
                    return Ok(None);
                }
                let n = self.chars.len();
                return Ok(Some(self.take(n)));
            }
        }
    }

    fn take(&mut self, n: usize) -> String {
        self.chars.drain(..n).collect()
    }
}

/// `open_text(path)`.
pub fn open_text(path: &Path) -> io::Result<TextReader> {
    Ok(TextReader::new(open_binary(path)?))
}

/// `sniff(path, n=4096)`: the first non-blank characters of the (decompressed) file.
pub fn sniff(path: &Path, n: usize) -> Result<String, ScanFail> {
    let read = || -> io::Result<Vec<u8>> {
        let mut f = open_binary(path)?;
        let mut head = Vec::new();
        let mut buf = vec![0u8; n];
        while head.len() < n {
            let k = f.read(&mut buf[..n - head.len()])?;
            if k == 0 {
                break;
            }
            head.extend_from_slice(&buf[..k]);
        }
        Ok(head)
    };
    match read() {
        Ok(head) => {
            let h = head.strip_prefix(&[0xef, 0xbb, 0xbf][..]).unwrap_or(&head);
            Ok(lstrip(&String::from_utf8_lossy(h)).to_string())
        }
        Err(e) => {
            let (ty, msg) = io_exc(&e);
            if ty == "error" {
                Err(ScanFail::Unhandled(format!("zlib.error: {msg}")))
            } else {
                Err(ScanFail::Parse(ScanParseError(format!(
                    "cannot read the uploaded file ({msg})"
                ))))
            }
        }
    }
}
