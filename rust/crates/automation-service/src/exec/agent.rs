//! What the subprocess executors (ansible_playbook, salt_ssh) share: Python-faithful process
//! spawning (asyncio.create_subprocess_exec: env dict order, PATH search over the child's env,
//! `start_new_session`, `close_fds` + `pass_fds`, exec errors as `[Errno N] ...: 'prog'`),
//! `tempfile.TemporaryDirectory`, the per-run ssh-agent helpers of ansible_playbook.py
//! (`_start_ssh_agent`, `_agent_add_key`), asyncio's `StreamReader.readline` (64 KiB limit),
//! cancellation cleanup (the runner drops the future = Python task cancellation), the
//! inventory-service GETs and the Python exception texts they can raise.

use super::ExecError;
use crate::state::S;
use serde_json::Value;
use std::{
    ffi::{CString, OsString},
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::OnceLock,
    time::Duration,
};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

// ------------------------------------------------------------------ Python exception texts

/// `type(v).__name__` of a decoded JSON value.
pub(crate) fn tname(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            if n.to_string().bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
                "int"
            } else {
                "float"
            }
        }
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// `v.get(k)`: AttributeError on anything but a dict.
pub(crate) fn dget<'a>(v: &'a Value, k: &str) -> Result<Option<&'a Value>, ExecError> {
    match v {
        Value::Object(m) => Ok(m.get(k)),
        other => Err(no_attr(other, "get")),
    }
}

pub(crate) fn no_attr(v: &Value, attr: &str) -> ExecError {
    ExecError(format!("'{}' object has no attribute '{attr}'", tname(v)))
}

/// `str(v).strip()`-free `v.strip()` / `v.rstrip()` on a value that must be a str.
pub(crate) fn as_str<'a>(v: &'a Value, attr: &str) -> Result<&'a str, ExecError> {
    match v {
        Value::String(s) => Ok(s),
        other => Err(no_attr(other, attr)),
    }
}

/// `repr()` of a str.
pub(crate) fn repr(s: &str) -> String {
    crate::pyval::py_repr(&Value::String(s.to_string()))
}

/// `os.strerror(errno)`.
pub(crate) fn strerror(errno: i32) -> String {
    let t = io::Error::from_raw_os_error(errno).to_string();
    match t.rfind(" (os error ") {
        Some(i) => t[..i].to_string(),
        None => t,
    }
}

/// `str(OSError)` for an error about `filename`: `[Errno 2] No such file or directory: 'x'`.
pub(crate) fn oserror(e: &io::Error, filename: Option<&str>) -> ExecError {
    match e.raw_os_error() {
        Some(n) => match filename {
            Some(f) => ExecError(format!("[Errno {n}] {}: {}", strerror(n), repr(f))),
            None => ExecError(format!("[Errno {n}] {}", strerror(n))),
        },
        None => ExecError(e.to_string()),
    }
}

/// `str(UnicodeDecodeError)` of `bytes.decode()` (strict UTF-8), None when it decodes.
pub(crate) fn utf8_error(b: &[u8]) -> Option<String> {
    let e = std::str::from_utf8(b).err()?;
    let start = e.valid_up_to();
    let (end, reason) = match e.error_len() {
        None => (b.len(), "unexpected end of data"),
        Some(n) => (
            start + n,
            if matches!(b[start], 0x80..=0xC1 | 0xF5..=0xFF) {
                "invalid start byte"
            } else {
                "invalid continuation byte"
            },
        ),
    };
    Some(if end - start == 1 {
        format!(
            "'utf-8' codec can't decode byte 0x{:02x} in position {start}: {reason}",
            b[start]
        )
    } else {
        format!(
            "'utf-8' codec can't decode bytes in position {start}-{}: {reason}",
            end - 1
        )
    })
}

/// `json.loads(body)` (what httpx's `Response.json()` does), with `str(JSONDecodeError)`.
pub(crate) fn json_loads(body: &[u8]) -> Result<Value, ExecError> {
    match crate::pyval::loads(body) {
        Ok(v) => Ok(v),
        Err(crate::pyval::LoadErr::Json(e)) => {
            let doc: Vec<char> = String::from_utf8_lossy(body).chars().collect();
            let pos = e.pos.min(doc.len());
            let before = &doc[..pos];
            let lineno = before.iter().filter(|c| **c == '\n').count() + 1;
            let colno = match before.iter().rposition(|c| *c == '\n') {
                Some(i) => pos - i,
                None => pos + 1,
            };
            if e.msg == "recursion" {
                return Err(ExecError(
                    "maximum recursion depth exceeded while decoding a JSON object from a unicode string".into(),
                ));
            }
            Err(ExecError(format!(
                "{}: line {lineno} column {colno} (char {})",
                e.msg, e.pos
            )))
        }
        Err(crate::pyval::LoadErr::Decode) => Err(ExecError(
            utf8_error(body).unwrap_or_else(|| "'utf-8' codec can't decode bytes".into()),
        )),
    }
}

/// `str(exc)` of the httpx exception a reqwest failure stands for (measured against httpx
/// 0.27.2: a refused/unreachable connect is "All connection attempts failed", a DNS failure
/// "[Errno -2] Name or service not known", every timeout an empty string).
pub(crate) fn httpx_text(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        return String::new();
    }
    let mut src: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(s) = src {
        let t = s.to_string();
        if let Some(i) = t.find("failed to lookup address information: ") {
            let msg = &t[i + "failed to lookup address information: ".len()..];
            let n = match msg {
                "Name or service not known" => -2,
                "Temporary failure in name resolution" => -3,
                "Non-recoverable failure in name resolution" => -4,
                "No address associated with hostname" => -5,
                "Servname not supported for ai_socktype" => -8,
                _ => -2,
            };
            return format!("[Errno {n}] {msg}");
        }
        src = s.source();
    }
    if e.is_connect() {
        return "All connection attempts failed".into();
    }
    if e.is_body() || e.is_decode() {
        return "peer closed connection without sending complete message body".into();
    }
    "Server disconnected without sending a response.".into()
}

// ------------------------------------------------------------------ inventory-service

/// One GET answer: status and body.
pub(crate) struct Resp {
    pub status: u16,
    pub body: Vec<u8>,
}
impl Resp {
    /// `r.json()`.
    pub fn json(&self) -> Result<Value, ExecError> {
        json_loads(&self.body)
    }
}

/// The `httpx.AsyncClient(base_url=inventory_service_url, timeout=10)` block of an executor:
/// one service token minted for the block, X-Caller-Token minted per request where Python
/// spreads `**_caller_headers()`.
pub(crate) struct Inventory<'a> {
    s: &'a S,
    tok: String,
}

impl<'a> Inventory<'a> {
    pub fn new(s: &'a S) -> Self {
        Inventory {
            tok: s.token("inventory-service"),
            s,
        }
    }
    /// The GET, with the transport error as httpx would have raised it.
    pub async fn get_raw(
        &self,
        path: &str,
        query: &[(&str, String)],
        caller: bool,
    ) -> Result<Resp, reqwest::Error> {
        if has_dot_segment(path) {
            // Hardening: an id of "." or ".." would re-target the internal URL; answered
            // as not found without a request (Python interpolates ids raw).
            return Ok(Resp {
                status: 404,
                body: b"{\"detail\":\"Not Found\"}".to_vec(),
            });
        }
        let url = format!("{}{}", self.s.cfg.inventory_service_url, path);
        let mut rb = self
            .s
            .http
            .get(url)
            .header("X-Service-Token", &self.tok)
            .timeout(Duration::from_secs(10));
        if !query.is_empty() {
            rb = rb.query(query);
        }
        if caller {
            for (k, v) in self.s.caller_headers(None) {
                rb = rb.header(k, v);
            }
        }
        let r = rb.send().await?;
        let status = r.status().as_u16();
        let body = r.bytes().await?.to_vec();
        Ok(Resp { status, body })
    }
    /// The GET; a transport error escapes the executor (`[error] {exc}`).
    pub async fn get(&self, path: &str, query: &[(&str, String)], caller: bool) -> Result<Resp, ExecError> {
        self.get_raw(path, query, caller)
            .await
            .map_err(|e| ExecError(httpx_text(&e)))
    }
}

/// Does a request path contain a dot segment that a URL parser would resolve away: "." or
/// "..", including the percent-encoded spellings WHATWG treats the same ("%2e", ".%2e", "%2E%2E"
/// ...), which is what approval::seg turns an id of "." or ".." into.
pub(crate) fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|p| {
        let d = p.to_ascii_lowercase().replace("%2e", ".");
        d == "." || d == ".."
    })
}

/// One path segment for an f-string-interpolated id (`str(v)`), percent-encoded so an id can
/// never add path parts (crate-wide hardening, see approval::seg).
pub(crate) fn seg(v: &Value) -> String {
    crate::approval::seg(&crate::pyval::py_str(v))
}

// ------------------------------------------------------------------ tempfile

/// `tempfile.gettempdir()`: TMPDIR, TEMP, TMP, /tmp, /var/tmp, /usr/tmp, cwd; the first one a
/// file can be created in. Cached for the process, like Python's `tempfile.tempdir`.
fn gettempdir() -> Option<PathBuf> {
    static T: OnceLock<Option<PathBuf>> = OnceLock::new();
    T.get_or_init(|| {
        let mut cands: Vec<PathBuf> = vec![];
        for k in ["TMPDIR", "TEMP", "TMP"] {
            if let Some(v) = std::env::var_os(k) {
                if !v.is_empty() {
                    cands.push(PathBuf::from(v));
                }
            }
        }
        for d in ["/tmp", "/var/tmp", "/usr/tmp"] {
            cands.push(PathBuf::from(d));
        }
        if let Ok(c) = std::env::current_dir() {
            cands.push(c);
        }
        for d in cands {
            let d = abspath(&d);
            let probe = d.join(format!(".srprobe{}", rand_name()));
            if std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe)
                .is_ok()
            {
                let _ = std::fs::remove_file(&probe);
                return Some(d);
            }
        }
        None
    })
    .clone()
}

fn abspath(p: &Path) -> PathBuf {
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    // os.path.normpath
    let mut out: Vec<std::ffi::OsString> = vec![];
    for c in joined.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(x) => out.push(x.to_os_string()),
            _ => {}
        }
    }
    let mut p = PathBuf::from("/");
    for c in out {
        p.push(c);
    }
    p
}

/// tempfile._RandomNameSequence: 8 of `abcdefghijklmnopqrstuvwxyz0123456789_`.
fn rand_name() -> String {
    use rand::Rng;
    const CH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
    let mut r = rand::thread_rng();
    (0..8).map(|_| CH[r.gen_range(0..CH.len())] as char).collect()
}

/// `tempfile.TemporaryDirectory()`: `<tmp>/tmpXXXXXXXX`, mode 0700, removed (recursively) on drop.
pub(crate) struct TmpDir {
    path: PathBuf,
}

impl TmpDir {
    pub fn new() -> Result<TmpDir, ExecError> {
        use std::os::unix::fs::DirBuilderExt;
        let Some(base) = gettempdir() else {
            return Err(ExecError(
                "[Errno 2] No usable temporary directory found".into(),
            ));
        };
        for _ in 0..10000 {
            let p = base.join(format!("tmp{}", rand_name()));
            match std::fs::DirBuilder::new().mode(0o700).create(&p) {
                Ok(()) => return Ok(TmpDir { path: p }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(oserror(&e, Some(&p.to_string_lossy()))),
            }
        }
        Err(ExecError("[Errno 17] No usable temporary file name found".into()))
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn join(&self, p: &str) -> String {
        format!("{}/{p}", self.path.display())
    }
    pub fn str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// `open(path, "w")` + write: mode 0666 & ~umask, UTF-8 text.
pub(crate) fn write_text(path: &str, text: &str) -> Result<(), ExecError> {
    std::fs::write(path, text.as_bytes()).map_err(|e| oserror(&e, Some(path)))
}

/// `os.makedirs(path, exist_ok=True)` (mode 0777 & ~umask).
pub(crate) fn makedirs(path: &str) -> Result<(), ExecError> {
    std::fs::create_dir_all(path).map_err(|e| oserror(&e, Some(path)))
}

// ------------------------------------------------------------------ spawning

/// `{**os.environ, **over}`: environ order, overridden keys keep their place, new ones last.
pub(crate) fn env_with(over: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    for (k, v) in over {
        match env.iter_mut().find(|(ek, _)| ek == k) {
            Some(slot) => slot.1 = OsString::from(v),
            None => env.push((OsString::from(k), OsString::from(v))),
        }
    }
    env
}

/// One `asyncio.create_subprocess_exec(*argv, ...)`.
pub(crate) struct Spawn<'a> {
    pub argv: Vec<String>,
    /// The child's whole environment (None = inherit os.environ as is).
    pub env: Option<Vec<(OsString, OsString)>>,
    pub cwd: Option<&'a Path>,
    pub new_session: bool,
    /// `pass_fds=(fd,)`: the one fd (besides 0-2) the child keeps, at the same number.
    pub pass_fd: Option<RawFd>,
    pub stdin: Stdio,
    pub stdout: Stdio,
    pub stderr: Stdio,
    pub kill_on_drop: bool,
}

struct Prepared {
    _own: Vec<CString>,
    cands: Vec<*const libc::c_char>,
    argv: Vec<*const libc::c_char>,
    envp: Vec<*const libc::c_char>,
    setsid: bool,
    keep: Option<RawFd>,
}
// The pointers point into `_own`, which moves with them and is never mutated.
unsafe impl Send for Prepared {}
unsafe impl Sync for Prepared {}

fn cstr(b: &[u8]) -> Result<CString, ExecError> {
    CString::new(b).map_err(|_| ExecError("embedded null byte".into()))
}

impl Spawn<'_> {
    pub fn new(argv: Vec<String>) -> Self {
        Spawn {
            argv,
            env: None,
            cwd: None,
            new_session: false,
            pass_fd: None,
            stdin: Stdio::inherit(),
            stdout: Stdio::inherit(),
            stderr: Stdio::inherit(),
            kill_on_drop: false,
        }
    }

    /// Spawns; an exec failure is the OSError Python raises (`[Errno 2] ...: 'ansible-playbook'`).
    pub fn spawn(self) -> Result<Child, ExecError> {
        let env: Vec<(OsString, OsString)> = self.env.unwrap_or_else(|| std::env::vars_os().collect());
        let prog = self.argv[0].clone();
        // os.get_exec_path(env): the child's own PATH, else os.defpath.
        let path = env
            .iter()
            .find(|(k, _)| k == "PATH")
            .map(|(_, v)| v.as_bytes().to_vec())
            .unwrap_or_else(|| b"/bin:/usr/bin".to_vec());
        let mut own: Vec<CString> = vec![];
        let mut cand_idx = vec![];
        if prog.contains('/') {
            own.push(cstr(prog.as_bytes())?);
            cand_idx.push(0);
        } else {
            for dir in path.split(|b| *b == b':') {
                let mut p = dir.to_vec();
                if !p.is_empty() && !p.ends_with(b"/") {
                    p.push(b'/');
                }
                p.extend_from_slice(prog.as_bytes());
                cand_idx.push(own.len());
                own.push(cstr(&p)?);
            }
        }
        let argv_start = own.len();
        for a in &self.argv {
            own.push(cstr(a.as_bytes())?);
        }
        let env_start = own.len();
        for (k, v) in &env {
            let mut kv = k.clone().into_vec();
            kv.push(b'=');
            kv.extend_from_slice(v.as_bytes());
            own.push(cstr(&kv)?);
        }
        let cands = cand_idx.iter().map(|i| own[*i].as_ptr()).collect();
        let mut argv: Vec<*const libc::c_char> = own[argv_start..env_start].iter().map(|c| c.as_ptr()).collect();
        argv.push(std::ptr::null());
        let mut envp: Vec<*const libc::c_char> = own[env_start..].iter().map(|c| c.as_ptr()).collect();
        envp.push(std::ptr::null());
        let prep = Prepared {
            _own: own,
            cands,
            argv,
            envp,
            setsid: self.new_session,
            keep: self.pass_fd,
        };

        let mut cmd = Command::new(&prog);
        cmd.args(&self.argv[1..])
            .stdin(self.stdin)
            .stdout(self.stdout)
            .stderr(self.stderr)
            .kill_on_drop(self.kill_on_drop);
        if let Some(c) = self.cwd {
            cmd.current_dir(c);
        }
        // SAFETY: only async-signal-safe calls (setsid, close_range, fcntl, execve) on
        // memory prepared before the fork.
        unsafe {
            cmd.pre_exec(move || {
                let prep = &prep; // the whole struct (it is Send + Sync), not its pointer fields
                if prep.setsid && libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                // close_fds=True: nothing but 0-2 (and pass_fds) survives the exec.
                libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32 /* CLOSE_RANGE_CLOEXEC */);
                if let Some(fd) = prep.keep {
                    libc::fcntl(fd, libc::F_SETFD, 0);
                }
                let mut saved = 0;
                let mut last = libc::ENOENT;
                for c in &prep.cands {
                    libc::execve(*c, prep.argv.as_ptr(), prep.envp.as_ptr());
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOENT);
                    if e != libc::ENOENT && e != libc::ENOTDIR && saved == 0 {
                        saved = e;
                    }
                    last = e;
                }
                Err(io::Error::from_raw_os_error(if saved != 0 { saved } else { last }))
            });
        }
        let child = cmd.spawn().map_err(|e| oserror(&e, Some(&prog)));
        drop(cmd); // closes the parent's copies of the child's pipe ends
        child
    }
}

/// `os.pipe()` (both ends close-on-exec).
pub(crate) fn pipe() -> Result<(OwnedFd, OwnedFd), ExecError> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: pipe2 fills two fds we then own.
    let r = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if r != 0 {
        return Err(oserror(&io::Error::last_os_error(), None));
    }
    // SAFETY: freshly created, owned by nobody else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// `stdout=PIPE, stderr=STDOUT`: one pipe on both fds; returns (read end, stdout, stderr).
pub(crate) fn merged_output() -> Result<(OwnedFd, Stdio, Stdio), ExecError> {
    let (r, w) = pipe()?;
    let w2 = w.try_clone().map_err(|e| oserror(&e, None))?;
    Ok((r, Stdio::from(w), Stdio::from(w2)))
}

/// The vault password pipe: `os.pipe()`, write `password\n`, close the write end.
pub(crate) fn password_pipe(password: &str) -> Result<OwnedFd, ExecError> {
    let (r, w) = pipe()?;
    let data = format!("{password}\n");
    // SAFETY: writing a small buffer to a pipe we own.
    let n = unsafe { libc::write(w.as_raw_fd(), data.as_ptr().cast(), data.len()) };
    if n < 0 {
        return Err(oserror(&io::Error::last_os_error(), None));
    }
    drop(w);
    Ok(r)
}

pub(crate) fn receiver(fd: OwnedFd) -> Result<tokio::net::unix::pipe::Receiver, ExecError> {
    tokio::net::unix::pipe::Receiver::from_owned_fd(fd).map_err(|e| oserror(&e, None))
}

/// `proc.communicate()` output of a merged pipe: everything until EOF.
pub(crate) async fn read_all(fd: OwnedFd) -> Result<Vec<u8>, ExecError> {
    let mut rx = receiver(fd)?;
    let mut out = vec![];
    rx.read_to_end(&mut out)
        .await
        .map_err(|e| oserror(&e, None))?;
    Ok(out)
}

/// Python's `returncode`: the exit status, or `-signal`.
pub(crate) fn returncode(st: std::process::ExitStatus) -> i64 {
    use std::os::unix::process::ExitStatusExt;
    match st.code() {
        Some(c) => c as i64,
        None => -(st.signal().unwrap_or(0) as i64),
    }
}

/// asyncio `StreamReader` line iteration (`async for line in proc.stdout`): lines end at
/// b"\n"; a line over the 64 KiB limit raises ValueError out of the loop.
pub(crate) struct Lines {
    rx: tokio::net::unix::pipe::Receiver,
    buf: Vec<u8>,
    eof: bool,
}

const LIMIT: usize = 64 * 1024;

impl Lines {
    pub fn new(fd: OwnedFd) -> Result<Lines, ExecError> {
        Ok(Lines {
            rx: receiver(fd)?,
            buf: Vec::new(),
            eof: false,
        })
    }
    async fn fill(&mut self) -> Result<(), ExecError> {
        let mut chunk = vec![0u8; 256 * 1024];
        let n = self
            .rx
            .read(&mut chunk)
            .await
            .map_err(|e| oserror(&e, None))?;
        if n == 0 {
            self.eof = true;
        } else {
            self.buf.extend_from_slice(&chunk[..n]);
        }
        Ok(())
    }
    /// `readline()`; None = b"" (end of iteration).
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, ExecError> {
        let mut offset = 0usize;
        let isep;
        loop {
            let buflen = self.buf.len();
            if buflen > offset {
                if let Some(i) = self.buf[offset..].iter().position(|b| *b == b'\n') {
                    isep = offset + i;
                    break;
                }
                offset = buflen;
                if offset > LIMIT {
                    return Err(self.overrun("Separator is not found, and chunk exceed the limit", offset));
                }
            }
            if self.eof {
                let rest = std::mem::take(&mut self.buf);
                return Ok(if rest.is_empty() { None } else { Some(rest) });
            }
            self.fill().await?;
        }
        if isep > LIMIT {
            return Err(self.overrun("Separator is found, but chunk is longer than limit", isep));
        }
        let line: Vec<u8> = self.buf.drain(..=isep).collect();
        Ok(Some(line))
    }
    fn overrun(&mut self, msg: &str, consumed: usize) -> ExecError {
        if self.buf.get(consumed) == Some(&b'\n') {
            self.buf.drain(..=consumed);
        } else {
            self.buf.clear();
        }
        ExecError(msg.to_string())
    }
}

// ------------------------------------------------------------------ signals and cleanup

pub(crate) fn signal(pid: u32, group: bool, sig: i32) {
    // SAFETY: plain kill(2)/killpg(2); ESRCH (already gone) is ignored like ProcessLookupError.
    unsafe {
        if group {
            libc::killpg(pid as libc::pid_t, sig);
        } else {
            libc::kill(pid as libc::pid_t, sig);
        }
    }
}

/// A child process the executor started.
pub(crate) struct Proc {
    pub child: Child,
    /// Started with start_new_session: signals go to its process group.
    pub group: bool,
}

impl Proc {
    fn alive(&mut self) -> Option<u32> {
        match self.child.try_wait() {
            Ok(None) => self.child.id(),
            _ => None,
        }
    }
    /// `_kill_process_group(pid, SIGTERM)` / `terminate()`: only while it is unreaped.
    pub fn term(&mut self) {
        if let Some(pid) = self.alive() {
            signal(pid, self.group, libc::SIGTERM);
        }
    }
    /// The cancellation path: SIGTERM, wait up to 5 s, SIGKILL, reap (blocking; own thread).
    fn term_wait_kill_blocking(&mut self) {
        let Some(pid) = self.alive() else { return };
        signal(pid, self.group, libc::SIGTERM);
        for _ in 0..100 {
            if self.alive().is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if let Some(pid) = self.alive() {
            signal(pid, self.group, libc::SIGKILL);
        }
        for _ in 0..200 {
            if self.alive().is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn reap_blocking(&mut self) {
        for _ in 0..40 {
            if self.alive().is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Everything one run holds, released in Python's order when the future is dropped
/// mid-run (task cancellation) or an error escapes: the main child gets SIGTERM, up to 5 s,
/// then SIGKILL; then the ssh-agent is terminated; then the temporary directory goes.
#[derive(Default)]
pub(crate) struct Scope {
    pub main: Option<Proc>,
    pub agent: Option<Proc>,
    pub tmp: Option<TmpDir>,
}

impl Scope {
    /// The normal path: terminate the agent (no wait, as Python) and remove the tempdir.
    pub fn finish(&mut self) {
        if let Some(mut a) = self.agent.take() {
            a.term();
            std::thread::spawn(move || a.reap_blocking());
        }
        self.tmp.take();
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let main = self.main.take();
        let agent = self.agent.take();
        let tmp = self.tmp.take();
        if main.is_none() && agent.is_none() {
            drop(tmp);
            return;
        }
        std::thread::spawn(move || {
            if let Some(mut m) = main {
                m.term_wait_kill_blocking();
            }
            if let Some(mut a) = agent {
                a.term();
                a.reap_blocking();
            }
            drop(tmp);
        });
    }
}

// ------------------------------------------------------------------ ssh-agent

/// `_start_ssh_agent(tmpdir)`: `ssh-agent -D -a <tmp>/agent.sock` in its own session; waits
/// up to ~5 s for the socket. None (after SIGTERM to its group) when it never appears.
pub(crate) async fn start_ssh_agent(tmp: &TmpDir) -> Result<(Option<Proc>, String), ExecError> {
    let sock = tmp.join("agent.sock");
    let mut sp = Spawn::new(vec!["ssh-agent".into(), "-D".into(), "-a".into(), sock.clone()]);
    sp.stdout = Stdio::null();
    sp.stderr = Stdio::null();
    sp.new_session = true;
    let mut p = Proc {
        child: sp.spawn()?,
        group: true,
    };
    for _ in 0..50 {
        if Path::new(&sock).exists() {
            return Ok((Some(p), sock));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    p.term();
    std::thread::spawn(move || p.reap_blocking());
    Ok((None, sock))
}

/// `_agent_add_key(sock, private_key)`: `ssh-add -` with the key on stdin.
pub(crate) async fn agent_add_key(sock: &str, private_key: Option<&Value>) -> Result<bool, ExecError> {
    let Some(key) = private_key.filter(|k| crate::pyval::truthy(k)) else {
        return Ok(false);
    };
    let mut sp = Spawn::new(vec!["ssh-add".into(), "-".into()]);
    sp.stdin = Stdio::piped();
    sp.stdout = Stdio::null();
    sp.stderr = Stdio::piped();
    sp.env = Some(env_with(&[("SSH_AUTH_SOCK", sock)]));
    sp.kill_on_drop = true;
    let mut child = sp.spawn()?;
    let key = as_str(key, "endswith")?;
    let mut bytes = key.as_bytes().to_vec();
    if !key.ends_with('\n') {
        bytes.push(b'\n');
    }
    let stdin = child.stdin.take();
    let stderr = child.stderr.take();
    let w = async move {
        if let Some(mut si) = stdin {
            use tokio::io::AsyncWriteExt;
            // communicate() ignores BrokenPipe/ConnectionReset on stdin.
            let _ = si.write_all(&bytes).await;
            let _ = si.shutdown().await;
        }
    };
    let r = async move {
        let mut out = vec![];
        if let Some(mut se) = stderr {
            let _ = se.read_to_end(&mut out).await;
        }
    };
    tokio::join!(w, r);
    let st = child.wait().await.map_err(|e| oserror(&e, None))?;
    Ok(st.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UnicodeDecodeError texts recorded from CPython 3.12 (automation_exec_b2_pyerr_gen.py).
    #[test]
    fn utf8_errors_match_cpython() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/automation_exec_b2_utf8.jsonl");
        let data = std::fs::read_to_string(path).expect("fixture");
        let mut n = 0;
        for line in data.lines() {
            let rec = crate::pyval::loads(line.as_bytes()).unwrap();
            let b = hex::decode(rec["hex"].as_str().unwrap()).unwrap();
            let want = rec["err"].as_str().map(str::to_string);
            assert_eq!(utf8_error(&b), want, "{}", rec["hex"]);
            n += 1;
        }
        assert!(n > 500);
    }

    #[test]
    fn hostile_ids_stay_one_segment() {
        let p = |id: &str| format!("/api/v1/internal/hosts/{}", seg(&Value::String(id.into())));
        assert_eq!(p("a/../b"), "/api/v1/internal/hosts/a%2F..%2Fb");
        assert_eq!(p("x?y"), "/api/v1/internal/hosts/x%3Fy");
        assert_eq!(p("x#y"), "/api/v1/internal/hosts/x%23y");
        assert_eq!(p("%2e%2e"), "/api/v1/internal/hosts/%252e%252e");
        assert!(!has_dot_segment(&p("a/../b")));
        assert!(!has_dot_segment(&p("%2e%2e")));
        assert!(has_dot_segment(&p("..")));
        assert!(has_dot_segment(&p(".")));
        assert!(!has_dot_segment(&p("6b1f6f5e-3d0a-4c0e-9a51-000000000001")));
        assert!(has_dot_segment("/x/.%2E/y") && has_dot_segment("/x/%2e/y"));
        // Why the guard: reqwest resolves an encoded dot segment, so seg("..") alone would
        // still re-target the request.
        let u = reqwest::Url::parse(&format!("http://inv{}", p(".."))).unwrap();
        assert_eq!(u.path(), "/api/v1/internal/");
    }

    #[test]
    fn json_error_text() {
        assert_eq!(
            json_loads(b"").unwrap_err().0,
            "Expecting value: line 1 column 1 (char 0)"
        );
        assert_eq!(
            json_loads(b"{\n  \"a\": x}").unwrap_err().0,
            "Expecting value: line 2 column 8 (char 9)"
        );
    }
}
