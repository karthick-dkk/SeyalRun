//! Port of app/_ssh_exec.py (one-shot command over SSH) and app/_host_session.py (one root
//! session to one inventory host, output streamed) on russh, with asyncssh's behaviour where
//! the service shows it: login order (keyboard-interactive then password), known_hosts
//! semantics, exit status mapping, and the exception texts Python prints for failures.
//! Also Python's `shlex.quote` / `shlex.split`.

use crate::approval::seg;
use super::ssh_keys::{key_of_secret, sig_algorithms};
use super::ssh_known::KnownHosts;
use super::{Publisher, RunRequest};
use crate::state::S;
use russh::client;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use futures_util::FutureExt;
use russh::{ChannelMsg, MethodKind};
use serde_json::Value;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ===================================================================== shlex

/// `shlex.quote(s)`.
pub fn shlex_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c)) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

// ---- app/_sudo_stdin.py: password and script over one stdin, without bash running the password.
//
// `sudo -k -S -p '' bash -s` with "<password>\n<script>" on stdin is only safe while sudo really
// reads the first line. Under a NOPASSWD rule it never does, and the password line would reach
// bash as the first line of the script. So sudo starts a reader instead: it takes stdin a line
// at a time into a variable (data, never run) until the line equal to a one-time random
// sentinel, and only then execs the bash that reads the script.

/// `READER`: $0 is the sentinel, "$@" the script's own arguments.
pub const SUDO_READER: &str = r#"while IFS= read -r l; do [ "$l" = "$0" ] && exec bash -s -- "$@"; done; exit 97"#;

/// `new_sentinel()`: unguessable, so no password (or line of one) can equal it.
pub fn new_sentinel() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// `sudo_guard(sentinel, args)`: what sudo runs in place of `bash -s -- <args>`.
pub fn sudo_guard(sentinel: &str, args: &str) -> String {
    format!("bash -c '{SUDO_READER}' {sentinel} {args}").trim_end().to_string()
}

/// `guarded_stdin(password, sentinel, script)`.
pub fn guarded_stdin(password: &str, sentinel: &str, script: &str) -> String {
    format!("{password}\n{sentinel}\n{script}")
}

/// `shlex.split(s)` (posix, whitespace_split, no comments). Err = the ValueError text.
pub fn shlex_split(s: &str) -> Result<Vec<String>, String> {
    let ws = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    // `state` persists between tokens, as shlex.state does: None = EOF seen.
    let mut state: Option<char> = Some(' ');
    loop {
        let mut token = String::new();
        let mut quoted = false;
        let mut escapedstate = ' ';
        loop {
            let next = chars.get(i).copied();
            if next.is_some() {
                i += 1;
            }
            match state {
                None => break,
                Some(' ') => match next {
                    None => {
                        state = None;
                        break;
                    }
                    Some(c) if ws(c) => {
                        if !token.is_empty() || quoted {
                            break;
                        }
                    }
                    Some('\\') => {
                        escapedstate = 'a';
                        state = Some('\\');
                    }
                    Some(c) if c == '\'' || c == '"' => state = Some(c),
                    Some(c) => {
                        token.push(c);
                        state = Some('a');
                    }
                },
                Some(q) if q == '\'' || q == '"' => {
                    quoted = true;
                    match next {
                        None => return Err("No closing quotation".into()),
                        Some(c) if c == q => state = Some('a'),
                        Some('\\') if q == '"' => {
                            escapedstate = q;
                            state = Some('\\');
                        }
                        Some(c) => token.push(c),
                    }
                }
                Some('\\') => match next {
                    None => return Err("No escaped character".into()),
                    Some(c) => {
                        if (escapedstate == '\'' || escapedstate == '"') && c != '\\' && c != escapedstate {
                            token.push('\\');
                        }
                        token.push(c);
                        state = Some(escapedstate);
                    }
                },
                Some(_) => match next {
                    None => {
                        state = None;
                        break;
                    }
                    Some(c) if ws(c) => {
                        state = Some(' ');
                        if !token.is_empty() || quoted {
                            break;
                        }
                    }
                    Some(c) if c == '\'' || c == '"' => state = Some(c),
                    Some('\\') => {
                        escapedstate = 'a';
                        state = Some('\\');
                    }
                    Some(c) => token.push(c),
                },
            }
        }
        if token.is_empty() && !quoted {
            return Ok(out);
        }
        out.push(token);
    }
}

// ===================================================================== errors

/// An exception the Python code would have seen: its class name and `str(exc)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshError {
    pub py_type: &'static str,
    pub msg: String,
}

impl std::fmt::Display for SshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}
impl std::error::Error for SshError {}

const OS_TYPES: [&str; 13] = [
    "OSError",
    "gaierror",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "ConnectionAbortedError",
    "BrokenPipeError",
    "TimeoutError",
    "FileNotFoundError",
    "PermissionError",
    "IsADirectoryError",
    "NotADirectoryError",
    "BlockingIOError",
    "InterruptedError",
];
const ASYNCSSH_TYPES: [&str; 13] = [
    "PermissionDenied",
    "HostKeyNotVerifiable",
    "ConnectionLost",
    "ProtocolError",
    "KeyExchangeFailed",
    "MACError",
    "CompressionError",
    "ServiceNotAvailable",
    "ProtocolNotSupported",
    "IllegalUserName",
    "DisconnectError",
    "ChannelOpenError",
    "ProcessError",
];

impl SshError {
    pub fn new(py_type: &'static str, msg: impl Into<String>) -> SshError {
        SshError {
            py_type,
            msg: msg.into(),
        }
    }
    /// `type(exc).__name__`.
    pub fn type_name(&self) -> &'static str {
        self.py_type
    }
    /// `isinstance(exc, LOST_ERRORS)`: OSError, asyncssh.Error or asyncio.TimeoutError.
    pub fn is_lost(&self) -> bool {
        OS_TYPES.contains(&self.py_type) || ASYNCSSH_TYPES.contains(&self.py_type)
    }
    /// `isinstance(exc, (ConnectionError, TimeoutError))`.
    pub fn is_connection_or_timeout(&self) -> bool {
        matches!(
            self.py_type,
            "ConnectionRefusedError" | "ConnectionResetError" | "ConnectionAbortedError" | "BrokenPipeError" | "TimeoutError"
        )
    }
    fn timeout() -> SshError {
        SshError::new("TimeoutError", "")
    }
    fn lost() -> SshError {
        SshError::new("ConnectionLost", "Connection lost")
    }
}

fn errno_type(e: i32) -> &'static str {
    match e {
        libc::ECONNREFUSED => "ConnectionRefusedError",
        libc::ECONNRESET => "ConnectionResetError",
        libc::ECONNABORTED => "ConnectionAbortedError",
        libc::EPIPE | libc::ESHUTDOWN => "BrokenPipeError",
        libc::ETIMEDOUT => "TimeoutError",
        libc::ENOENT => "FileNotFoundError",
        libc::EACCES | libc::EPERM => "PermissionError",
        libc::EISDIR => "IsADirectoryError",
        libc::ENOTDIR => "NotADirectoryError",
        libc::EAGAIN | libc::EALREADY | libc::EINPROGRESS => "BlockingIOError",
        libc::EINTR => "InterruptedError",
        _ => "OSError",
    }
}

fn strerror(e: i32) -> String {
    // SAFETY: strerror returns a pointer to a static, NUL-terminated message.
    unsafe { std::ffi::CStr::from_ptr(libc::strerror(e)) }
        .to_string_lossy()
        .into_owned()
}

/// `OSError(errno, strerror)` as Python prints it.
fn os_error(e: i32) -> SshError {
    SshError::new(errno_type(e), format!("[Errno {e}] {}", strerror(e)))
}

/// The error of opening a file, `open(path)` style: `[Errno 2] No such file or directory: '/x'`.
fn file_error(e: &std::io::Error, path: &str) -> SshError {
    let n = e.raw_os_error().unwrap_or(libc::EIO);
    SshError::new(
        errno_type(n),
        format!(
            "[Errno {n}] {}: {}",
            strerror(n),
            crate::pyval::py_repr(&Value::String(path.to_string()))
        ),
    )
}

// ===================================================================== TCP (asyncio semantics)

fn addr_repr(a: &SocketAddr) -> String {
    match a {
        SocketAddr::V4(v) => format!("('{}', {})", v.ip(), v.port()),
        SocketAddr::V6(v) => format!("('{}', {}, {}, {})", v.ip(), v.port(), v.flowinfo(), v.scope_id()),
    }
}

/// loop.getaddrinfo(host, port, type=SOCK_STREAM), with IP literals short-circuited.
async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, SshError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let h = host.to_string();
    tokio::task::spawn_blocking(move || {
        let Ok(node) = std::ffi::CString::new(h) else {
            return Err(SshError::new("ValueError", "embedded null character"));
        };
        let svc = std::ffi::CString::new(port.to_string()).unwrap_or_default();
        // SAFETY: plain getaddrinfo/freeaddrinfo use with a zeroed hints struct.
        unsafe {
            let mut hints: libc::addrinfo = std::mem::zeroed();
            hints.ai_family = libc::AF_UNSPEC;
            hints.ai_socktype = libc::SOCK_STREAM;
            let mut res: *mut libc::addrinfo = std::ptr::null_mut();
            let rc = libc::getaddrinfo(node.as_ptr(), svc.as_ptr(), &hints, &mut res);
            if rc != 0 {
                let msg = std::ffi::CStr::from_ptr(libc::gai_strerror(rc)).to_string_lossy().into_owned();
                return Err(SshError::new("gaierror", format!("[Errno {rc}] {msg}")));
            }
            let mut out = Vec::new();
            let mut p = res;
            while !p.is_null() {
                let ai = &*p;
                if ai.ai_family == libc::AF_INET {
                    let sa = &*(ai.ai_addr as *const libc::sockaddr_in);
                    let ip = std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                    out.push(SocketAddr::new(ip.into(), port));
                } else if ai.ai_family == libc::AF_INET6 {
                    let sa = &*(ai.ai_addr as *const libc::sockaddr_in6);
                    let ip = std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr);
                    out.push(SocketAddr::V6(std::net::SocketAddrV6::new(
                        ip,
                        port,
                        sa.sin6_flowinfo,
                        sa.sin6_scope_id,
                    )));
                }
                p = ai.ai_next;
            }
            libc::freeaddrinfo(res);
            Ok(out)
        }
    })
    .await
    .map_err(|_| SshError::new("OSError", "resolver task failed"))?
}

/// One nonblocking connect, reporting errors the way asyncio's sock_connect raises them:
/// an error of connect() itself is `[Errno N] strerror`, one reported later is
/// `[Errno N] Connect call failed (addr)`.
async fn connect_one(addr: SocketAddr) -> Result<tokio::net::TcpStream, SshError> {
    let domain = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: socket() returns a new descriptor we own (or -1).
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(os_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
    }
    // SAFETY: fd is a fresh, valid descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let (storage, len) = sockaddr_of(&addr);
    // SAFETY: storage holds a sockaddr of `len` bytes.
    let rc = unsafe { libc::connect(fd.as_raw_fd(), &storage as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        if e != libc::EINPROGRESS && e != libc::EINTR {
            return Err(os_error(e));
        }
        let afd = tokio::io::unix::AsyncFd::with_interest(fd, tokio::io::Interest::WRITABLE)
            .map_err(|e| os_error(e.raw_os_error().unwrap_or(libc::EIO)))?;
        let mut g = afd
            .writable()
            .await
            .map_err(|e| os_error(e.raw_os_error().unwrap_or(libc::EIO)))?;
        g.clear_ready();
        drop(g);
        let fd = afd.into_inner();
        let mut err: libc::c_int = 0;
        let mut l = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: SO_ERROR into a c_int.
        unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut err as *mut _ as *mut libc::c_void,
                &mut l,
            )
        };
        if err != 0 {
            return Err(SshError::new(
                errno_type(err),
                format!("[Errno {err}] Connect call failed {}", addr_repr(&addr)),
            ));
        }
        return into_stream(fd);
    }
    into_stream(fd)
}

fn into_stream(fd: OwnedFd) -> Result<tokio::net::TcpStream, SshError> {
    let std = std::net::TcpStream::from(fd);
    let _ = std.set_nodelay(true);
    tokio::net::TcpStream::from_std(std).map_err(|e| os_error(e.raw_os_error().unwrap_or(libc::EIO)))
}

fn sockaddr_of(a: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: zeroed sockaddr_storage is a valid value; we fill the matching family.
    let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match a {
        SocketAddr::V4(v) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*v.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_in fits in sockaddr_storage.
            unsafe { std::ptr::write(&mut st as *mut _ as *mut libc::sockaddr_in, sin) };
            (st, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v.port().to_be(),
                sin6_flowinfo: v.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v.ip().octets(),
                },
                sin6_scope_id: v.scope_id(),
            };
            // SAFETY: sockaddr_in6 fits in sockaddr_storage.
            unsafe { std::ptr::write(&mut st as *mut _ as *mut libc::sockaddr_in6, sin6) };
            (st, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

/// loop.create_connection(host, port): every address in turn; one error is raised as is,
/// several identical ones as the first, different ones as `OSError: Multiple exceptions: ...`.
async fn tcp_connect(host: &str, port: u16) -> Result<(tokio::net::TcpStream, String), SshError> {
    let addrs = resolve(host, port).await?;
    let mut errs: Vec<SshError> = Vec::new();
    for a in addrs {
        match connect_one(a).await {
            Ok(s) => return Ok((s, a.ip().to_string())),
            Err(e) => errs.push(e),
        }
    }
    match errs.len() {
        0 => Err(SshError::new("OSError", "getaddrinfo() returned empty list")),
        1 => Err(errs.remove(0)),
        _ if errs.iter().all(|e| e.msg == errs[0].msg) => Err(errs.remove(0)),
        _ => Err(SshError::new(
            "OSError",
            format!(
                "Multiple exceptions: {}",
                errs.iter().map(|e| e.msg.as_str()).collect::<Vec<_>>().join(", ")
            ),
        )),
    }
}

// ===================================================================== known_hosts

static WARNED_NO_HOSTKEY: AtomicBool = AtomicBool::new(false);

/// `_known_hosts()`: the configured path (strict), or None with a one-time warning.
pub fn known_hosts_path(s: &S) -> Option<String> {
    let p = crate::pyval::py_strip(&s.cfg.ssh_known_hosts_path);
    if !p.is_empty() {
        return Some(p.to_string());
    }
    if !WARNED_NO_HOSTKEY.swap(true, Ordering::SeqCst) {
        tracing::warn!(target: "app._ssh_exec", "SSH host-key verification disabled (SSH_KNOWN_HOSTS_PATH unset) — MITM risk");
    }
    None
}

struct Verify {
    trusted: Vec<PublicKey>,
    revoked: Vec<PublicKey>,
}

// ===================================================================== client

#[derive(Default)]
struct Shared {
    /// Why the host key was refused (HostKeyNotVerifiable text).
    hostkey: Option<SshError>,
    /// How the session ended, mapped to the asyncssh exception (None = still open).
    ended: Option<SshError>,
}

struct Handler {
    verify: Option<Verify>,
    host: String,
    shared: Arc<Mutex<Shared>>,
}

/// The wire code of a disconnect reason (the enum is neither `Copy` nor `Clone` in russh 0.54).
fn disc_code(d: &russh::Disconnect) -> u32 {
    use russh::Disconnect as D;
    match d {
        D::HostNotAllowedToConnect => 1,
        D::ProtocolError => 2,
        D::KeyExchangeFailed => 3,
        D::MACError => 5,
        D::CompressionError => 6,
        D::ServiceNotAvailable => 7,
        D::ProtocolVersionNotSupported => 8,
        D::HostKeyNotVerifiable => 9,
        D::ConnectionLost => 10,
        D::ByApplication => 11,
        D::TooManyConnections => 12,
        D::AuthCancelledByUser => 13,
        D::NoMoreAuthMethodsAvailable => 14,
        D::IllegalUserName => 15,
        _ => 4,
    }
}

fn disc_error(code: u32, reason: &str) -> Option<SshError> {
    let t = match code {
        2 => "ProtocolError",
        3 => "KeyExchangeFailed",
        5 => "MACError",
        6 => "CompressionError",
        7 => "ServiceNotAvailable",
        8 => "ProtocolNotSupported",
        9 => "HostKeyNotVerifiable",
        10 => "ConnectionLost",
        11 => return None, // DISC_BY_APPLICATION: a clean close
        14 => "PermissionDenied",
        15 => "IllegalUserName",
        _ => return Some(SshError::new("DisconnectError", format!("{reason} (error {code})"))),
    };
    Some(SshError::new(t, reason))
}

fn map_russh(e: &russh::Error) -> SshError {
    match e {
        russh::Error::IO(io) => match io.raw_os_error() {
            Some(n) => os_error(n),
            None => SshError::lost(),
        },
        russh::Error::KeepaliveTimeout => SshError::new("ConnectionLost", "Server not responding to keepalive"),
        russh::Error::HUP | russh::Error::Disconnect | russh::Error::SendError | russh::Error::RecvError => {
            SshError::lost()
        }
        russh::Error::NoCommonAlgo { .. } | russh::Error::Kex | russh::Error::KexInit => {
            SshError::new("KeyExchangeFailed", format!("{e}"))
        }
        russh::Error::PacketAuth | russh::Error::DecryptionError => SshError::new("MACError", "MAC verification failed"),
        other => SshError::new("ProtocolError", format!("{other}")),
    }
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // A certificate host key is checked as "no trusted key" (asyncssh would check it against
        // @cert-authority entries; residual difference, fails closed).
        let key: &PublicKey = match key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key,
            _ => {
                if self.verify.is_none() {
                    return Ok(true);
                }
                if let Ok(mut g) = self.shared.lock() {
                    g.hostkey = Some(SshError::new(
                        "HostKeyNotVerifiable",
                        format!("Host key is not trusted for host {}", self.host),
                    ));
                }
                return Ok(false);
            }
        };
        let Some(v) = &self.verify else { return Ok(true) };
        let why = if v.revoked.iter().any(|k| k.key_data() == key.key_data()) {
            "Host key is revoked"
        } else if v.trusted.iter().any(|k| k.key_data() == key.key_data()) {
            return Ok(true);
        } else {
            "Host key is not trusted"
        };
        if let Ok(mut g) = self.shared.lock() {
            g.hostkey = Some(SshError::new("HostKeyNotVerifiable", format!("{why} for host {}", self.host)));
        }
        Ok(false)
    }

    async fn disconnected(&mut self, reason: client::DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        let err = match &reason {
            client::DisconnectReason::ReceivedDisconnect(i) => disc_error(disc_code(&i.reason_code), &i.message),
            client::DisconnectReason::Error(e) => Some(map_russh(e)),
        };
        if let Ok(mut g) = self.shared.lock() {
            if g.ended.is_none() {
                g.ended = Some(err.unwrap_or_else(SshError::lost));
            }
        }
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            client::DisconnectReason::Error(e) => Err(e),
        }
    }
}

/// How a host is logged in to: `password=` or `client_keys=[import_private_key(...)]`.
#[derive(Clone)]
enum Auth {
    Password(Option<String>),
    Key(Arc<PrivateKey>),
}

/// connect kwargs of `_ssh_exec.run_command` / `HostSession._connect` for one login.
fn auth_of(secret_type: &str, secret: &Value, password_default: bool) -> Result<Auth, SshError> {
    if secret_type == "ssh_key" {
        return Ok(Auth::Key(Arc::new(key_of_secret(secret)?)));
    }
    if secret_type == "password" || password_default {
        // secret.get("password", ""): a JSON null is None (no password at all).
        let pw = match secret.get("password") {
            None => Some(String::new()),
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Null) => None,
            Some(other) => Some(crate::pyval::py_str(other)),
        };
        return Ok(Auth::Password(pw));
    }
    // Neither: asyncssh logs in with its default keys/agent only, which this service has none of.
    Ok(Auth::Password(None))
}

pub(crate) struct Conn {
    handle: client::Handle<Handler>,
    shared: Arc<Mutex<Shared>>,
}

impl Conn {
    fn ended(&self) -> Option<SshError> {
        self.shared.lock().ok().and_then(|g| g.ended.clone())
    }
    async fn close(&self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
    }
}

struct Target<'a> {
    host: &'a str,
    port: u16,
    username: &'a str,
    auth: Auth,
    known: Option<&'a str>,
    keepalive: bool,
}

async fn read_known(path: &str) -> Result<KnownHosts, SshError> {
    let raw = tokio::fs::read(path).await.map_err(|e| file_error(&e, path))?;
    let text = String::from_utf8(raw).map_err(|e| {
        let p = e.utf8_error().valid_up_to();
        SshError::new(
            "UnicodeDecodeError",
            format!("'utf-8' codec can't decode byte 0x{:02x} in position {p}: invalid start byte", e.as_bytes()[p]),
        )
    })?;
    KnownHosts::parse(&text)
}

/// asyncssh.connect / tunnel.connect_ssh for one target over `stream`.
async fn ssh_over<St>(t: &Target<'_>, stream: St, peer_addr: &str) -> Result<Conn, SshError>
where
    St: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut cfg = client::Config {
        inactivity_timeout: None,
        ..Default::default()
    };
    if t.keepalive {
        cfg.keepalive_interval = Some(Duration::from_secs(15));
        cfg.keepalive_max = 4;
    }
    let verify = match t.known {
        None => None,
        Some(path) => {
            let kh = read_known(path).await?;
            let m = kh.lookup(t.host, peer_addr, t.port);
            if !m.trusted.is_empty() {
                // Only the algorithms of the trusted keys are offered, as asyncssh does.
                let mut algs = Vec::new();
                for k in &m.trusted {
                    for a in sig_algorithms(&k.algorithm()) {
                        if !algs.contains(&a) {
                            algs.push(a);
                        }
                    }
                }
                cfg.preferred.key = algs.into();
            }
            Some(Verify {
                trusted: m.trusted,
                revoked: m.revoked,
            })
        }
    };
    let shared = Arc::new(Mutex::new(Shared::default()));
    let handler = Handler {
        verify,
        host: t.host.to_string(),
        shared: shared.clone(),
    };
    let handle = match client::connect_stream(Arc::new(cfg), stream, handler).await {
        Ok(h) => h,
        Err(e) => {
            let g = shared.lock().map(|g| (g.hostkey.clone(), g.ended.clone())).unwrap_or_default();
            return Err(match (g.0, g.1, &e) {
                (Some(hk), _, _) => hk,
                (_, Some(end), _) => end,
                (_, _, russh::Error::UnknownKey) => {
                    SshError::new("HostKeyNotVerifiable", format!("Host key is not trusted for host {}", t.host))
                }
                _ => map_russh(&e),
            });
        }
    };
    let mut conn = Conn { handle, shared };
    match login(&mut conn, t).await {
        Ok(true) => Ok(conn),
        Ok(false) => {
            conn.close().await;
            Err(SshError::new(
                "PermissionDenied",
                format!("Permission denied for user {} on host {}", t.username, t.host),
            ))
        }
        Err(e) => Err(conn.ended().unwrap_or_else(|| map_russh(&e))),
    }
}

/// asyncssh's client auth: publickey with the given key; or keyboard-interactive answering a
/// single password prompt, then password (the password is sent once only).
async fn login(c: &mut Conn, t: &Target<'_>) -> Result<bool, russh::Error> {
    let user = t.username.to_string();
    let methods: Vec<MethodKind> = match c.handle.authenticate_none(user.clone()).await? {
        client::AuthResult::Success => return Ok(true),
        client::AuthResult::Failure { remaining_methods, .. } => remaining_methods.to_vec(),
    };
    match &t.auth {
        Auth::Key(k) => {
            if !methods.contains(&MethodKind::PublicKey) {
                return Ok(false);
            }
            let hash = if k.algorithm().is_rsa() {
                c.handle.best_supported_rsa_hash().await?.flatten()
            } else {
                None
            };
            let r = c
                .handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(k.clone(), hash))
                .await?;
            Ok(r.success())
        }
        Auth::Password(None) => Ok(false),
        Auth::Password(Some(pw)) => {
            let mut methods = methods;
            let mut pw_left = Some(pw.clone());
            if methods.contains(&MethodKind::KeyboardInteractive) {
                let mut r = c
                    .handle
                    .authenticate_keyboard_interactive_start(user.clone(), None::<String>)
                    .await?;
                loop {
                    match r {
                        client::KeyboardInteractiveAuthResponse::Success => return Ok(true),
                        client::KeyboardInteractiveAuthResponse::Failure { remaining_methods, .. } => {
                            methods = remaining_methods.to_vec();
                            break;
                        }
                        client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                            let answer = if prompts.is_empty() {
                                Some(Vec::new())
                            } else if prompts.len() == 1 {
                                let p = prompts[0].prompt.to_lowercase();
                                if p.contains("password") || p.contains("passcode") {
                                    pw_left.take().map(|p| vec![p])
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            match answer {
                                Some(a) => {
                                    r = c.handle.authenticate_keyboard_interactive_respond(a).await?;
                                }
                                // asyncssh abandons the challenge and moves to the next method.
                                None => break,
                            }
                        }
                    }
                }
            }
            if let Some(pw) = pw_left {
                if methods.contains(&MethodKind::Password) {
                    return Ok(c.handle.authenticate_password(user, pw).await?.success());
                }
            }
            Ok(false)
        }
    }
}

async fn connect_direct(t: &Target<'_>) -> Result<Conn, SshError> {
    let (stream, peer) = tcp_connect(t.host, t.port).await?;
    ssh_over(t, stream, &peer).await
}

// ===================================================================== run_command

/// ProxyJump through another host (run_command's gateway_* arguments).
#[derive(Clone, Debug)]
pub struct Gateway {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub secret_type: String,
    pub secret: Value,
}

/// Python's NO_EXIT_STATUS: a command that ended without reporting how.
pub const NO_EXIT_STATUS: i32 = 255;

/// `exit_code(status)`.
pub fn exit_code(status: Option<i32>) -> i32 {
    status.unwrap_or(NO_EXIT_STATUS)
}

/// Incremental strict UTF-8 decoder (asyncssh's channel decoder with errors="strict").
#[derive(Default)]
struct Strict {
    pending: Vec<u8>,
    out: String,
}
impl Strict {
    /// false = invalid data: asyncssh raises ProtocolError and the connection is closed.
    fn feed(&mut self, data: &[u8]) -> bool {
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(data);
        match std::str::from_utf8(&buf) {
            Ok(s) => {
                self.out.push_str(s);
                true
            }
            Err(e) => {
                if e.error_len().is_some() {
                    return false;
                }
                let ok = e.valid_up_to();
                self.out.push_str(std::str::from_utf8(&buf[..ok]).unwrap_or_default());
                self.pending = buf[ok..].to_vec();
                true
            }
        }
    }
}

/// `conn.run(command, input=stdin_data, check=False)` on an open connection.
async fn run_on(conn: &Conn, command: &str, stdin_data: Option<&str>) -> Result<(i32, String, String), SshError> {
    let chan = match conn.handle.channel_open_session().await {
        Ok(c) => c,
        Err(e) => return Err(conn.ended().unwrap_or_else(|| map_russh(&e))),
    };
    let (mut rd, wr) = chan.split();
    if let Err(e) = wr.exec(true, command.as_bytes()).await {
        return Err(conn.ended().unwrap_or_else(|| map_russh(&e)));
    }
    let input = stdin_data.filter(|s| !s.is_empty()).map(|s| s.as_bytes().to_vec());
    let writer = async {
        if let Some(b) = input {
            // Only after the exec request was accepted; a failed write means the command ended.
            if wr.data(&b[..]).await.is_ok() {
                let _ = wr.eof().await;
            }
        }
    };
    let reader = async {
        let (mut out, mut err) = (Strict::default(), Strict::default());
        let mut status: Option<i32> = None;
        let mut broken = false;
        while let Some(msg) = rd.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if !out.feed(&data) {
                        broken = true;
                        break;
                    }
                }
                ChannelMsg::ExtendedData { data, ext } => {
                    if ext == 1 && !err.feed(&data) {
                        broken = true;
                        break;
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status as i32),
                ChannelMsg::ExitSignal { .. } => status = Some(-1),
                ChannelMsg::Failure => {}
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        if broken {
            status = None;
        }
        (status, out.out, err.out, broken)
    };
    let ((status, out, err, broken), ()) = tokio::join!(reader, writer);
    if broken {
        // ProtocolError(UnicodeDecodeError) closes the whole connection.
        conn.close().await;
    }
    Ok((exit_code(status), out, err))
}

/// `_ssh_exec.run_command`: connect (optionally through a gateway), run, return
/// (exit_code, stdout, stderr).
#[allow(clippy::too_many_arguments)]
pub async fn run_command(
    s: &S,
    host: &str,
    port: u16,
    username: &str,
    secret_type: &str,
    secret: &Value,
    command: &str,
    stdin_data: Option<&str>,
    gateway: Option<Gateway>,
) -> Result<(i32, String, String), SshError> {
    let known = known_hosts_path(s);
    let auth = auth_of(secret_type, secret, false)?;
    let target = Target {
        host,
        port,
        username,
        auth,
        known: known.as_deref(),
        keepalive: false,
    };
    // `if gateway_host and gateway_secret`
    let gw = gateway.filter(|g| !g.host.is_empty() && crate::pyval::truthy(&g.secret));
    let Some(g) = gw else {
        let conn = connect_direct(&target).await?;
        let r = run_on(&conn, command, stdin_data).await;
        conn.close().await;
        return r;
    };
    let gauth = auth_of(&g.secret_type, &g.secret, false)?;
    let gt = Target {
        host: &g.host,
        port: g.port,
        username: &g.username,
        auth: gauth,
        known: known.as_deref(),
        keepalive: false,
    };
    let tunnel = connect_direct(&gt).await?;
    let r = async {
        let ch = tunnel
            .handle
            .channel_open_direct_tcpip(host, port as u32, "", 0)
            .await
            .map_err(|e| match e {
                russh::Error::ChannelOpenFailure(f) => SshError::new("ChannelOpenError", open_failure_text(f)),
                other => tunnel.ended().unwrap_or_else(|| map_russh(&other)),
            })?;
        let conn = ssh_over(&target, ch.into_stream(), "").await?;
        let r = run_on(&conn, command, stdin_data).await;
        conn.close().await;
        r
    }
    .await;
    tunnel.close().await;
    r
}

fn open_failure_text(f: russh::ChannelOpenFailure) -> &'static str {
    match f {
        russh::ChannelOpenFailure::AdministrativelyProhibited => "administratively prohibited",
        russh::ChannelOpenFailure::ConnectFailed => "Connection refused",
        russh::ChannelOpenFailure::UnknownChannelType => "unknown channel type",
        russh::ChannelOpenFailure::ResourceShortage => "resource shortage",
        _ => "open failed",
    }
}

// ===================================================================== HostSession

/// `HostSessionError`: the host cannot be operated on (lookup, credential or sudo problem).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSessionError(pub String);
impl std::fmt::Display for HostSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for HostSessionError {}

/// What `HostSession.run` (and `resolve`) can raise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    Host(HostSessionError),
    Ssh(SshError),
    /// Any other exception (e.g. a failed JSON decode): `str(exc)`, escapes the executor.
    Other(String),
    /// An httpx.HTTPError of a credential fetch: (`type(exc).__name__`, `str(exc)`).
    Http(&'static str, String),
}
impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Host(e) => e.fmt(f),
            SessionError::Ssh(e) => e.fmt(f),
            SessionError::Other(e) | SessionError::Http(_, e) => f.write_str(e),
        }
    }
}
impl From<SshError> for SessionError {
    fn from(e: SshError) -> Self {
        SessionError::Ssh(e)
    }
}
impl From<HostSessionError> for SessionError {
    fn from(e: HostSessionError) -> Self {
        SessionError::Host(e)
    }
}

/// One root SSH session to one inventory host (app/_host_session.py).
#[derive(Clone)]
pub struct HostSession {
    pub address: String,
    pub port: u16,
    pub username: String,
    pub secret_type: String,
    secret: Value,
    sudo_password: Option<String>,
    s: S,
}

/// The JSON body of an inventory response, as httpx `r.json()` would decode it.
pub(crate) async fn json_of(r: reqwest::Response) -> Result<Value, String> {
    let b = r.bytes().await.map_err(|e| format!("{e}"))?;
    crate::pyval::loads(&b).map_err(|e| match e {
        crate::pyval::LoadErr::Decode => "'utf-8' codec can't decode bytes".to_string(),
        crate::pyval::LoadErr::Json(j) => format!("{} (char {})", j.msg, j.pos),
    })
}

/// A JSON port value as Python would hand it to asyncssh (an int).
pub fn port_of(v: &Value, default: u16) -> u16 {
    match v {
        Value::Number(n) => n.as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(default),
        Value::Bool(true) => 1,
        _ => default,
    }
}

fn host_secret_of(cred: &Value) -> Value {
    match cred.get("secret") {
        Some(v) if crate::pyval::truthy(v) => v.clone(),
        _ => Value::Object(Default::default()),
    }
}

impl HostSession {
    pub fn new(
        s: &S,
        address: &str,
        port: u16,
        username: &str,
        secret_type: &str,
        secret: Value,
        sudo_password: Option<String>,
    ) -> HostSession {
        HostSession {
            address: address.to_string(),
            port,
            username: username.to_string(),
            secret_type: secret_type.to_string(),
            secret,
            sudo_password,
            s: s.clone(),
        }
    }

    /// `HostSession._secret_of(c, cred_id, subject)`: the credential with its secret,
    /// registered for masking.
    pub async fn secret_of(
        s: &S,
        publish: &Publisher,
        token: &str,
        cred_id: &str,
        subject: Option<&str>,
    ) -> Result<Value, SessionError> {
        if cred_id == "." || cred_id == ".." {
            // Not one path segment (WHATWG collapses even %2E%2E): never sent, not found.
            return Err(HostSessionError("credential lookup failed".into()).into());
        }
        let url = format!(
            "{}/api/v1/internal/credentials/{}/secret",
            s.cfg.inventory_service_url.trim_end_matches('/'),
            seg(cred_id)
        );
        let mut rq = s
            .http
            .get(url)
            .timeout(Duration::from_secs(10))
            .header("X-Service-Token", token);
        for (k, v) in s.caller_headers(subject) {
            rq = rq.header(k, v);
        }
        let r = rq.send().await.map_err(|e| SessionError::Other(http_err_text(&e)))?;
        if r.status().as_u16() != 200 {
            return Err(HostSessionError("credential lookup failed".into()).into());
        }
        let cred = json_of(r).await.map_err(SessionError::Other)?;
        let Value::Object(m) = &cred else {
            return Err(SessionError::Other(format!(
                "'{}' object has no attribute 'get'",
                super::ssh_keys::py_type(&cred)
            )));
        };
        if let Some(sec) = m.get("secret") {
            publish.register_secret_dict(sec);
        }
        Ok(cred)
    }

    /// `HostSession.resolve(host_id, request)`.
    pub async fn resolve(s: &S, host_id: &str, request: &RunRequest, publish: &Publisher) -> Result<HostSession, SessionError> {
        let tok = s.token("inventory-service");
        let base = s.cfg.inventory_service_url.trim_end_matches('/').to_string();
        if host_id == "." || host_id == ".." {
            return Err(HostSessionError("host lookup failed: 404".into()).into());
        }
        let r = s
            .http
            .get(format!("{base}/api/v1/internal/hosts/{}", seg(host_id)))
            .timeout(Duration::from_secs(10))
            .header("X-Service-Token", &tok)
            .send()
            .await
            .map_err(|e| SessionError::Other(http_err_text(&e)))?;
        if r.status().as_u16() != 200 {
            return Err(HostSessionError(format!("host lookup failed: {}", r.status().as_u16())).into());
        }
        let host = json_of(r).await.map_err(SessionError::Other)?;
        let mut cred_id: Option<String> = request
            .params
            .get("_host_credentials")
            .filter(|v| crate::pyval::truthy(v))
            .and_then(|m| m.get(host_id))
            .filter(|v| crate::pyval::truthy(v))
            .map(crate::pyval::py_str)
            .or_else(|| request.credential_id.clone().filter(|c| !c.is_empty()));
        if cred_id.is_none() {
            let mut rq = s
                .http
                .get(format!("{base}/api/v1/credentials"))
                .query(&[("host_id", host_id)])
                .timeout(Duration::from_secs(10))
                .header("X-Service-Token", &tok);
            for (k, v) in s.caller_headers(None) {
                rq = rq.header(k, v);
            }
            let r = rq.send().await.map_err(|e| SessionError::Other(http_err_text(&e)))?;
            let creds = if r.status().as_u16() == 200 {
                json_of(r).await.map_err(SessionError::Other)?
            } else {
                Value::Array(vec![])
            };
            if crate::pyval::truthy(&creds) {
                cred_id = creds
                    .get(0)
                    .and_then(|c| c.get("id"))
                    .filter(|v| crate::pyval::truthy(v))
                    .map(crate::pyval::py_str);
            }
        }
        let Some(cred_id) = cred_id else {
            return Err(HostSessionError("no credential available to connect".into()).into());
        };
        let cred = Self::secret_of(s, publish, &tok, &cred_id, None).await?;
        let mut sudo_pw = None;
        let login = cred.get("username").cloned().unwrap_or(Value::String("root".into()));
        if login != Value::String("root".into()) {
            let sudo_id = request.params.get("sudo_credential_id").filter(|v| crate::pyval::truthy(v));
            let sudo = match sudo_id {
                Some(id) if crate::pyval::py_str(id) != cred_id => {
                    Self::secret_of(s, publish, &tok, &crate::pyval::py_str(id), None).await?
                }
                _ => cred.clone(),
            };
            if sudo.get("secret_type").and_then(|v| v.as_str()) == Some("password") {
                sudo_pw = sudo
                    .get("secret")
                    .filter(|v| crate::pyval::truthy(v))
                    .and_then(|sec| sec.get("password"))
                    .filter(|v| crate::pyval::truthy(v))
                    .map(crate::pyval::py_str);
            }
        }
        let addr = ["ip", "ip_address"]
            .iter()
            .filter_map(|k| host.get(*k))
            .find(|v| crate::pyval::truthy(v))
            .map(crate::pyval::py_str)
            .unwrap_or_default();
        let port = host
            .get("port")
            .filter(|v| crate::pyval::truthy(v))
            .map(|v| port_of(v, 22))
            .unwrap_or(22);
        let username = cred
            .get("username")
            .filter(|v| crate::pyval::truthy(v))
            .map(crate::pyval::py_str)
            .unwrap_or_else(|| "root".into());
        let stype = cred
            .get("secret_type")
            .filter(|v| crate::pyval::truthy(v))
            .map(crate::pyval::py_str)
            .unwrap_or_else(|| "password".into());
        Ok(HostSession::new(s, &addr, port, &username, &stype, host_secret_of(&cred), sudo_pw))
    }

    async fn connect(&self) -> Result<Conn, SshError> {
        let known = known_hosts_path(&self.s);
        let auth = auth_of(&self.secret_type, &self.secret, true)?;
        let t = Target {
            host: &self.address,
            port: self.port,
            username: &self.username,
            auth,
            known: known.as_deref(),
            keepalive: true,
        };
        // connect_timeout=20 covers TCP, handshake and login.
        match tokio::time::timeout(Duration::from_secs(20), connect_direct(&t)).await {
            Ok(r) => r,
            Err(_) => Err(SshError::timeout()),
        }
    }

    /// `HostSession.run(script, argv, on_line, root=root)`: `bash -s` with the script on
    /// stdin, stdout+stderr merged and handed over line by line. Ok(None) = the connection
    /// ended before the command did.
    pub async fn run<F, Fut>(&self, script: &str, argv: &[String], mut on_line: F, root: bool) -> Result<Option<i32>, SessionError>
    where
        F: FnMut(String) -> Fut + Send,
        Fut: Future<Output = ()> + Send,
    {
        let conn = self.connect().await?;
        let r = self.run_in(&conn, script, argv, &mut on_line, root).await;
        conn.close().await;
        r
    }

    async fn run_in<F, Fut>(&self, conn: &Conn, script: &str, argv: &[String], on_line: &mut F, root: bool) -> Result<Option<i32>, SessionError>
    where
        F: FnMut(String) -> Fut + Send,
        Fut: Future<Output = ()> + Send,
    {
        let mut prefix = "";
        let mut stdin = script.to_string();
        if root && self.username != "root" {
            let (probe, _, _) = run_on(conn, "sudo -n true", None).await?;
            if probe == 0 {
                prefix = "sudo -n -- ";
            } else if let Some(pw) = self.sudo_password.as_deref().filter(|p| !p.is_empty()) {
                prefix = "sudo -k -S -p '' -- ";
                stdin = format!("{pw}\n{script}");
            } else {
                return Err(HostSessionError(format!(
                    "{} has no passwordless sudo and no password credential to use with sudo; set sudo_credential_id on the system template",
                    self.username
                ))
                .into());
            }
        }
        let command = format!(
            "{prefix}bash -s -- {}",
            argv.iter().map(|a| shlex_quote(a)).collect::<Vec<_>>().join(" ")
        );
        let chan = conn
            .handle
            .channel_open_session()
            .await
            .map_err(|e| conn.ended().unwrap_or_else(|| map_russh(&e)))?;
        let (mut rd, wr) = chan.split();
        wr.exec(true, command.as_bytes())
            .await
            .map_err(|e| conn.ended().unwrap_or_else(|| map_russh(&e)))?;
        let input = stdin.into_bytes();
        let writer = async {
            if !input.is_empty() && wr.data(&input[..]).await.is_err() {
                return; // the command ended early; its exit status says why
            }
            let _ = wr.eof().await;
        };
        let reader = async {
            let mut buf: Vec<u8> = Vec::new();
            let mut status: Option<i32> = None;
            let mut eof = false;
            // asyncssh's `async for line in proc.stdout` is `while not at_eof(): yield
            // readline()`: a readline that starts on an empty buffer before the EOF has
            // arrived returns "" at the EOF, and that "" is a line too. `blank` = the next
            // readline started that way. Whether the EOF is "already here" when the consumer
            // looks is timing: here, whether it is queued once on_line has returned.
            let mut blank = true;
            let mut ahead: Option<ChannelMsg> = None;
            let mut gone = false;
            loop {
                let msg = match ahead.take() {
                    Some(m) => m,
                    None if gone => break,
                    None => match rd.wait().await {
                        Some(m) => m,
                        None => break,
                    },
                };
                let data = match msg {
                    ChannelMsg::Data { data } => data.to_vec(),
                    ChannelMsg::ExtendedData { data, .. } => data.to_vec(),
                    ChannelMsg::ExitStatus { exit_status } => {
                        status = Some(exit_status as i32);
                        continue;
                    }
                    ChannelMsg::ExitSignal { .. } => {
                        status = Some(-1);
                        continue;
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => {
                        let close = matches!(msg, ChannelMsg::Close);
                        if !eof {
                            eof = true;
                            if !buf.is_empty() {
                                on_line(line_text(&buf)).await;
                                buf.clear();
                            } else if blank {
                                on_line(String::new()).await;
                            }
                        }
                        if close {
                            break;
                        }
                        continue;
                    }
                    _ => continue,
                };
                if eof {
                    continue;
                }
                buf.extend_from_slice(&data);
                while let Some(i) = buf.iter().position(|&c| c == b'\n') {
                    let line: Vec<u8> = buf.drain(..=i).collect();
                    on_line(line_text(&line)).await;
                }
                blank = buf.is_empty();
                if blank {
                    // at_eof(): has the EOF already been received?
                    loop {
                        match rd.wait().now_or_never() {
                            Some(Some(ChannelMsg::ExitStatus { exit_status })) => status = Some(exit_status as i32),
                            Some(Some(ChannelMsg::ExitSignal { .. })) => status = Some(-1),
                            Some(Some(m @ (ChannelMsg::Eof | ChannelMsg::Close))) => {
                                blank = false;
                                ahead = Some(m);
                                break;
                            }
                            Some(Some(m)) => {
                                ahead = Some(m);
                                break;
                            }
                            Some(None) => {
                                gone = true;
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }
            if !eof {
                // The connection went away under the channel: asyncssh's reader raises it.
                if let Some(e) = conn.ended() {
                    return Err(SessionError::Ssh(e));
                }
                if !buf.is_empty() {
                    on_line(line_text(&buf)).await;
                } else if blank {
                    on_line(String::new()).await;
                }
            }
            Ok(status)
        };
        let (r, ()) = tokio::join!(reader, writer);
        r
    }

    pub fn secret(&self) -> &Value {
        &self.secret
    }
}

/// A line as asyncssh's reader gives it (utf-8, errors="replace"), then `.rstrip("\r\n")`.
fn line_text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_end_matches(['\r', '\n']).to_string()
}

/// `type(exc).__name__` of an httpx failure (reqwest equivalent), used where Python formats it.
pub fn http_err_name(e: &reqwest::Error) -> &'static str {
    crate::state::err_name(e)
}

/// `str(exc)` of an httpx failure that escapes an executor (approximation: httpx's messages
/// are not reproduced byte for byte; the runner prints `[error] {exc}`).
pub fn http_err_text(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timed out".into()
    } else if e.is_connect() {
        "All connection attempts failed".into()
    } else {
        format!("{e}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shlex_matches_python() {
        let (mut n, mut bad) = (0, Vec::new());
        for l in include_str!("../../tests/b1_shlex.jsonl").lines() {
            let r: Value = serde_json::from_str(l).unwrap();
            let f = r["fn"].as_str().unwrap();
            let Some(input) = r["in"].as_str() else { continue };
            let got = match f {
                "quote" => serde_json::json!({ "out": shlex_quote(input) }),
                "split" => match shlex_split(input) {
                    Ok(v) => serde_json::json!({ "out": v }),
                    Err(e) => serde_json::json!({ "err": e }),
                },
                _ => continue,
            };
            let mut want = r.clone();
            let w = want.as_object_mut().unwrap();
            w.remove("fn");
            w.remove("in");
            w.remove("type");
            n += 1;
            if got != want {
                bad.push(format!("{f} {input:?}: got {got} want {want}"));
            }
        }
        assert!(bad.is_empty(), "{} of {n} differ:\n{}", bad.len(), bad.join("\n"));
        assert!(n > 1000);
        eprintln!("shlex_matches_python: {n} cases identical");
    }

    #[test]
    fn error_classes() {
        assert!(os_error(libc::ECONNREFUSED).is_connection_or_timeout());
        assert_eq!(os_error(libc::ECONNREFUSED).msg, "[Errno 111] Connection refused");
        assert!(SshError::timeout().is_lost() && SshError::timeout().is_connection_or_timeout());
        assert!(SshError::lost().is_lost() && !SshError::lost().is_connection_or_timeout());
        assert!(!SshError::new("KeyImportError", "x").is_lost());
        assert!(SshError::new("gaierror", "x").is_lost());
        assert_eq!(exit_code(None), 255);
        assert_eq!(line_text(b"a\r\n"), "a");
        assert_eq!(line_text(b"bad \xff\xfe end\n"), "bad \u{fffd}\u{fffd} end");
    }
}
