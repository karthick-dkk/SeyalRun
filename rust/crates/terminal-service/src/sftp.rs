//! SFTP file management (api/sftp.py), riding the live SSH connection of an active session.
//!
//! Same rules as Python: every operation resolves the SAME authorization record SSH used and
//! checks the specific action; every path is resolved by the SERVER's realpath and confined to
//! SFTP_ROOT; uploads land only in the root itself; transfers are audited with a result
//! (download and upload critically); 1 GiB ceiling.

use crate::fapi::{self, http, Body_, Fail, Fields, Res, VErr};
use crate::pyval::{py_str, truthy};
use crate::rest::{elevated_until, elevation_active, pget, py_in, role, service_token, user_id, username};
use crate::ssh::Conn;
use crate::up::{audit, identity_get, log_action};
use crate::{Req, S};
use axum::{
    body::Body,
    extract::{FromRequest, Multipart},
    response::Response,
};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CHUNK: usize = 64 * 1024;
const DEFAULT_PATH: &str = "/tmp";
pub const MAX_TRANSFER_BYTES: u64 = 1024 * 1024 * 1024;

// ---------------------------------------------------------------- posixpath

fn normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let initial = if path.starts_with('/') { 1 } else { 0 };
    // two leading slashes are kept, three or more collapse (POSIX)
    let initial = if initial == 1 && path.starts_with("//") && !path.starts_with("///") {
        2
    } else {
        initial
    };
    let mut comps: Vec<&str> = vec![];
    for c in path.split('/') {
        if c.is_empty() || c == "." {
            continue;
        }
        if c != ".."
            || (initial == 0 && comps.is_empty())
            || comps.last().is_some_and(|l| *l == "..")
        {
            comps.push(c);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    let joined = comps.join("/");
    let out = format!("{}{}", "/".repeat(initial), joined);
    if out.is_empty() {
        ".".into()
    } else {
        out
    }
}

fn join(a: &str, b: &str) -> String {
    if b.starts_with('/') {
        return b.to_string();
    }
    if a.is_empty() || a.ends_with('/') {
        format!("{a}{b}")
    } else {
        format!("{a}/{b}")
    }
}

fn basename(p: &str) -> &str {
    &p[p.rfind('/').map(|i| i + 1).unwrap_or(0)..]
}

fn dirname(p: &str) -> String {
    let i = p.rfind('/').map(|i| i + 1).unwrap_or(0);
    let head = &p[..i];
    if !head.is_empty() && head.chars().any(|c| c != '/') {
        head.trim_end_matches('/').to_string()
    } else {
        head.to_string()
    }
}

fn within_root(resolved: &str, root: &str) -> bool {
    let root = normpath(root);
    if root == "/" {
        return true;
    }
    let resolved = normpath(resolved);
    resolved == root || resolved.starts_with(&format!("{}/", root.trim_end_matches('/')))
}

#[derive(Debug, PartialEq)]
pub struct Denied(pub String);

/// Where an upload may land: the SFTP root itself, never beneath it.
pub fn upload_target(root: &str, resolved_base: &str, filename: &str) -> Result<String, Denied> {
    let root_n = normpath(root);
    if normpath(resolved_base) != root_n {
        return Err(Denied(resolved_base.to_string()));
    }
    let name = if filename.is_empty() { "upload" } else { filename };
    let target = join(&root_n, basename(name));
    if dirname(&target) != root_n || matches!(basename(&target), "" | "." | "..") {
        return Err(Denied(target));
    }
    Ok(target)
}

fn filemode(mode: u32) -> String {
    if mode == 0 {
        return String::new();
    }
    let kind = match mode & 0o170000 {
        0o040000 => 'd',
        0o020000 => 'c',
        0o060000 => 'b',
        0o100000 => '-',
        0o010000 => 'p',
        0o120000 => 'l',
        0o140000 => 's',
        _ => '?',
    };
    let mut s = String::from(kind);
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (i, (b, c)) in bits.iter().enumerate() {
        let on = mode & b != 0;
        let special = match i {
            2 => Some((0o4000, 's', 'S')),
            5 => Some((0o2000, 's', 'S')),
            8 => Some((0o1000, 't', 'T')),
            _ => None,
        };
        s.push(match special {
            Some((sb, lo, up)) if mode & sb != 0 => {
                if on {
                    lo
                } else {
                    up
                }
            }
            _ => {
                if on {
                    *c
                } else {
                    '-'
                }
            }
        });
    }
    s
}

// ---------------------------------------------------------------- shared plumbing

fn db_err(e: sqlx::Error) -> Fail {
    tracing::error!("database error: {e}");
    Fail::Unhandled
}

/// `str(exc)` of asyncssh's SFTPError: the status message the server sent ("No such file",
/// "Failure", "Permission denied"), without the status name in front.
fn sftp_err(e: russh_sftp::client::error::Error) -> String {
    match e {
        russh_sftp::client::error::Error::Status(st) => st.error_message,
        e => e.to_string(),
    }
}

fn trunc200(s: &str) -> String {
    s.chars().take(200).collect()
}

async fn open_sftp(conn: &Conn) -> Result<SftpSession, String> {
    let ch = conn
        .handle
        .channel_open_session()
        .await
        .map_err(|e| e.to_string())?;
    ch.request_subsystem(true, "sftp")
        .await
        .map_err(|e| e.to_string())?;
    SftpSession::new(ch.into_stream())
        .await
        .map_err(|e| e.to_string())
}

struct Ctx {
    sess: crate::db::Sess,
    conn: Arc<Conn>,
    root: String,
    uid: String,
    uname: String,
    sid: String,
}

/// Every refusal here is audited BEFORE the HTTP error is raised.
async fn authorize(
    s: &S,
    sid: &str,
    action: &str,
    uid: &str,
    uname: &str,
    role: &str,
    elevated: &str,
) -> Res<Ctx> {
    let sess = match crate::db::get(&s.db, sid).await.map_err(db_err)? {
        Some(r) if r.user_id == uid => r,
        _ => return http(404, "session not found"),
    };
    let act = format!("sftp.{action}");
    let fail_audit = |reason: String| {
        let (act, sess, sid) = (act.clone(), sess.clone(), sid.to_string());
        async move {
            audit(
                s,
                uid,
                uname,
                &act,
                "host",
                &sess.host_id,
                json!({"reason": reason, "host_name": sess.host_name}),
                "",
                Some(&sid),
                "failure",
            )
            .await;
        }
    };
    if sess.status != "active" {
        fail_audit(format!("session is {}", sess.status)).await;
        return http(409, format!("session is {}", sess.status));
    }
    let authz = identity_get(
        s,
        "/internal/authz/resolve",
        &[("user_id", uid), ("host_id", &sess.host_id)],
    )
    .await
    .map_err(|_| Fail::Unhandled)?;
    let actions = pget(&authz, "actions")?.cloned().unwrap_or(json!([]));
    let elevated_ok = (role == "admin" || role == "superadmin") && elevation_active(elevated)?;
    let has_creds = {
        let a = pget(&authz, "credential_ids")?.is_some_and(truthy);
        a || pget(&authz, "credential_id")?.is_some_and(truthy)
    };
    let granted = truthy(&actions) || has_creds;
    if !granted && !elevated_ok {
        let d = "no active authorization for this host";
        fail_audit(d.into()).await;
        return http(403, d);
    }
    if truthy(&actions) && !py_in(action, &actions)? && !elevated_ok {
        let d = format!("{action} action not permitted for this host");
        fail_audit(d.clone()).await;
        return http(403, d);
    }
    let conn = s.conns.lock().unwrap().get(sid).cloned();
    let Some(conn) = conn else {
        fail_audit("no live SSH connection".into()).await;
        return http(
            409,
            "no live SSH connection for this session — reconnect the terminal first",
        );
    };
    Ok(Ctx {
        sess,
        conn,
        root: s.cfg.sftp_root.clone(),
        uid: uid.to_string(),
        uname: uname.to_string(),
        sid: sid.to_string(),
    })
}

enum ResolveErr {
    Denied(Denied),
    Other(String),
}

/// Resolve through the SERVER's realpath, then confine to the root.
async fn resolve(sftp: &SftpSession, path: &str, root: &str) -> Result<String, ResolveErr> {
    let target = if path.starts_with('/') {
        path.to_string()
    } else {
        join(root, path)
    };
    let resolved = match sftp.canonicalize(target.clone()).await {
        Ok(r) => r,
        Err(_) => {
            // Non-existent leaf (an upload target, a mkdir): resolve the parent, re-attach the base.
            let n = normpath(&target);
            let d = dirname(&n);
            let parent = if d.is_empty() { "/".to_string() } else { d };
            let base = basename(&n).to_string();
            let rp = sftp
                .canonicalize(parent)
                .await
                .map_err(|e| ResolveErr::Other(e.to_string()))?;
            if base.is_empty() {
                rp
            } else {
                join(&rp, &base)
            }
        }
    };
    if !within_root(&resolved, root) {
        return Err(ResolveErr::Denied(Denied(resolved)));
    }
    Ok(resolved)
}

/// A path escape is an access-control event: audited (critically) and answered 403.
async fn deny_path(c: &Ctx, s: &S, action: &str, resolved: &str) -> Fail {
    let r = log_action(
        s,
        Some(&c.uid),
        &c.uname,
        &format!("sftp.{action}"),
        "host",
        &c.sess.host_id,
        json!({"path": resolved, "reason": "outside sftp root", "sftp_root": c.root,
               "host_name": c.sess.host_name}),
        "",
        Some(&c.sid),
        Some("failure"),
        true,
    )
    .await;
    match r {
        Err(_) => Fail::Unhandled,
        Ok(()) => Fail::Http(
            403,
            format!("path is outside the permitted SFTP root ({})", c.root),
        ),
    }
}

async fn fail_row(c: &Ctx, s: &S, action: &str, details: Value) {
    audit(
        s,
        &c.uid,
        &c.uname,
        &format!("sftp.{action}"),
        "host",
        &c.sess.host_id,
        details,
        "",
        Some(&c.sid),
        "failure",
    )
    .await;
}

async fn ok_row(c: &Ctx, s: &S, action: &str, details: Value, critical: bool) -> Res<()> {
    log_action(
        s,
        Some(&c.uid),
        &c.uname,
        &format!("sftp.{action}"),
        "host",
        &c.sess.host_id,
        details,
        "",
        Some(&c.sid),
        Some("success"),
        critical,
    )
    .await
    .map_err(|_| Fail::Unhandled)
}

/// Router-level token, then the endpoint's user dependencies, in FastAPI's order.
fn deps(s: &S, req: &Req) -> Res<(String, String, String, String)> {
    service_token(s, req)?;
    let uid = user_id(req)?;
    Ok((uid, username(req), role(req), elevated_until(req)))
}

fn sid_of(req: &Req) -> &str {
    &req.params[0]
}

fn json_ok(status: u16, v: Value) -> Response {
    fapi::json_response(status, &v)
}

// ---------------------------------------------------------------- list

pub async fn list_dir(s: &S, req: &Req) -> Res<Response> {
    let (uid, uname, role, el) = deps(s, req)?;
    let path = req.q("path").unwrap_or_else(|| DEFAULT_PATH.to_string());
    let c = authorize(s, sid_of(req), "sftp", &uid, &uname, &role, &el).await?;

    let listed: Result<(String, Vec<Value>), ResolveErr> = async {
        let sftp = open_sftp(&c.conn).await.map_err(ResolveErr::Other)?;
        let cwd = resolve(&sftp, &path, &c.root).await?;
        let rd = sftp
            .read_dir(cwd.clone())
            .await
            .map_err(|e| ResolveErr::Other(sftp_err(e)))?;
        let mut names: Vec<String> = rd.map(|e| e.file_name()).collect();
        names.sort();
        let mut entries = vec![];
        for name in names {
            if name == "." || name == ".." {
                continue;
            }
            let full = join(&cwd, &name);
            let Ok(attrs) = sftp.metadata(full.clone()).await else {
                continue;
            };
            let perm = attrs.permissions.unwrap_or(0);
            entries.push(json!({
                "name": name, "path": full, "is_dir": perm & 0o170000 == 0o040000,
                "size": attrs.size.unwrap_or(0),
                "mtime": attrs.mtime.unwrap_or(0) as f64,
                "mode": filemode(perm),
            }));
        }
        let _ = sftp.close().await;
        Ok((cwd, entries))
    }
    .await;
    let (cwd, entries) = match listed {
        Ok(x) => x,
        Err(ResolveErr::Denied(d)) => return Err(deny_path(&c, s, "list", &d.0).await),
        Err(ResolveErr::Other(e)) => {
            audit(
                s,
                &c.uid,
                &c.uname,
                "sftp.list",
                "host",
                &c.sess.host_id,
                json!({"path": path, "error": trunc200(&e)}),
                "",
                Some(&c.sid),
                "failure",
            )
            .await;
            return http(400, format!("cannot list '{path}': {e}"));
        }
    };
    ok_row(
        &c,
        s,
        "list",
        json!({"path": cwd, "entries": entries.len(), "host_name": c.sess.host_name}),
        false,
    )
    .await?;
    Ok(json_ok(200, json!({"path": cwd, "entries": entries})))
}

// ---------------------------------------------------------------- download

pub async fn download(s: &S, req: &Req) -> Res<Response> {
    let (uid, uname, role, el) = deps(s, req)?;
    let Some(path) = req.q("path") else {
        return Err(Fail::Validation(vec![fapi::missing_query("path")]));
    };
    let c = authorize(s, sid_of(req), "download", &uid, &uname, &role, &el).await?;

    let sftp = open_sftp(&c.conn).await.map_err(|e| {
        tracing::error!("sftp subsystem failed: {e}");
        Fail::Unhandled
    })?;
    let target = match resolve(&sftp, &path, &c.root).await {
        Ok(t) => t,
        Err(ResolveErr::Denied(d)) => return Err(deny_path(&c, s, "download", &d.0).await),
        Err(ResolveErr::Other(_)) => return Err(Fail::Unhandled),
    };
    let Ok(attrs) = sftp.metadata(target.clone()).await else {
        return http(404, format!("no such file: {path}"));
    };
    if attrs.permissions.unwrap_or(0) & 0o170000 == 0o040000 {
        return http(400, "cannot download a directory");
    }
    let size = attrs.size.unwrap_or(0);
    let _ = sftp.close().await;
    if size > MAX_TRANSFER_BYTES {
        fail_row(
            &c,
            s,
            "download",
            json!({"path": target, "bytes": size, "reason": "exceeds transfer limit"}),
        )
        .await;
        return http(
            413,
            format!(
                "file is {} MiB — exceeds the {} GiB transfer limit",
                size / (1024 * 1024),
                MAX_TRANSFER_BYTES / (1024 * 1024 * 1024)
            ),
        );
    }
    // critical, and BEFORE a single byte moves
    ok_row(
        &c,
        s,
        "download",
        json!({"path": target, "bytes": size, "host_name": c.sess.host_name}),
        true,
    )
    .await?;

    let fname = {
        let b = basename(&target);
        if b.is_empty() { "download" } else { b }.to_string()
    };
    // the header is latin-1 in Python; anything beyond is its UnicodeEncodeError (a 500)
    let mut disp = Vec::new();
    for ch in format!("attachment; filename=\"{fname}\"").chars() {
        match u8::try_from(ch as u32) {
            Ok(b) => disp.push(b),
            Err(_) => return Err(Fail::Unhandled),
        }
    }
    let disp = axum::http::HeaderValue::from_bytes(&disp).map_err(|_| Fail::Unhandled)?;

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(4);
    let conn = c.conn.clone();
    tokio::spawn(async move {
        let run = async {
            let sftp = open_sftp(&conn).await?;
            let mut f = sftp
                .open_with_flags(target, OpenFlags::READ)
                .await
                .map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; CHUNK];
            loop {
                let n = f.read(&mut buf).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                if tx.send(Ok(buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
            let _ = sftp.close().await;
            Ok::<_, String>(())
        };
        if let Err(e) = run.await {
            // headers are gone: the only honest signal is a broken stream
            let _ = tx.send(Err(std::io::Error::other(e))).await;
        }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut r = Response::new(Body::from_stream(stream));
    r.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    r.headers_mut()
        .insert(axum::http::header::CONTENT_DISPOSITION, disp);
    r.headers_mut().insert(
        axum::http::header::CONTENT_LENGTH,
        size.to_string().parse().unwrap(),
    );
    Ok(r)
}

// ---------------------------------------------------------------- upload

struct Spooled {
    path: std::path::PathBuf,
    size: u64,
    oversize: bool,
    filename: Option<String>,
    form_path: Option<String>,
}

impl Drop for Spooled {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn parse_failed() -> Fail {
    Fail::Http(400, "There was an error parsing the body".into())
}

/// Read the multipart body: `path` (form) and `file`. The file is spooled to disk, capped at
/// one byte over the transfer limit. Called AFTER the service-token and user checks, so an
/// unauthenticated caller cannot make this service spool anything (Python spools first).
async fn spool(req: &Req, body: Body) -> Res<Spooled> {
    let Some(ct) = req.h("content-type") else {
        return Err(Fail::Validation(missing_form(true, true)));
    };
    let ctl = ct.to_ascii_lowercase();
    if ctl.starts_with("application/x-www-form-urlencoded") {
        // A plain form can carry `path` but never a file part: Starlette parses it, FastAPI then
        // reports the file (and the path, if absent) as missing.
        let raw = axum::body::to_bytes(body, 1024 * 1024)
            .await
            .map_err(|_| parse_failed())?;
        let has_path = form_urlencoded::parse(&raw).any(|(k, _)| k == "path");
        return Err(Fail::Validation(missing_form(!has_path, true)));
    }
    if !ctl.starts_with("multipart/form-data") {
        return Err(Fail::Validation(missing_form(true, true)));
    }
    let request = axum::http::Request::builder()
        .header(axum::http::header::CONTENT_TYPE, ct)
        .body(body)
        .map_err(|_| parse_failed())?;
    let mut mp = Multipart::from_request(request, &())
        .await
        .map_err(|_| parse_failed())?;
    let tmp = std::env::temp_dir().join(format!("sr-term-up-{}", uuid::Uuid::new_v4()));
    let mut out = Spooled {
        path: tmp.clone(),
        size: 0,
        oversize: false,
        filename: None,
        form_path: None,
    };
    let mut fields = 0usize;
    let mut have_file = false;
    while let Some(mut field) = mp.next_field().await.map_err(|_| parse_failed())? {
        fields += 1;
        if fields > 2000 {
            return Err(parse_failed());
        }
        let name = field.name().unwrap_or("").to_string();
        if name == "file" && field.file_name().is_some() {
            have_file = true;
            out.filename = field.file_name().map(str::to_string);
            out.size = 0;
            out.oversize = false;
            let mut f = tokio::fs::File::create(&tmp).await.map_err(|e| {
                tracing::error!("spool create failed: {e}");
                Fail::Unhandled
            })?;
            while let Some(chunk) = field.chunk().await.map_err(|_| parse_failed())? {
                if out.oversize {
                    continue;
                }
                out.size += chunk.len() as u64;
                if out.size > MAX_TRANSFER_BYTES {
                    out.oversize = true;
                    continue;
                }
                f.write_all(&chunk).await.map_err(|e| {
                    tracing::error!("spool write failed: {e}");
                    Fail::Unhandled
                })?;
            }
            let _ = f.flush().await;
        } else if name == "path" {
            let mut buf = Vec::new();
            while let Some(chunk) = field.chunk().await.map_err(|_| parse_failed())? {
                buf.extend_from_slice(&chunk);
                if buf.len() > 1024 * 1024 {
                    return Err(parse_failed());
                }
            }
            out.form_path = Some(String::from_utf8_lossy(&buf).into_owned());
        } else {
            // unknown part: drained and ignored
            while field.chunk().await.map_err(|_| parse_failed())?.is_some() {}
        }
    }
    let _ = have_file;
    let mut errs = vec![];
    if out.form_path.is_none() {
        errs.push(missing_one("path"));
    }
    if !have_file {
        errs.push(missing_one("file"));
    }
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    Ok(out)
}

fn missing_one(name: &str) -> VErr {
    VErr::new(
        "missing",
        vec![json!("body"), json!(name)],
        "Field required",
        Value::Null,
    )
}

fn missing_form(path: bool, file: bool) -> Vec<VErr> {
    let mut v = vec![];
    if path {
        v.push(missing_one("path"));
    }
    if file {
        v.push(missing_one("file"));
    }
    v
}

pub async fn upload(s: &S, req: &Req, body: Body) -> Res<Response> {
    let (uid, uname, role, el) = deps(s, req)?;
    let sp = spool(req, body).await?;
    let path = sp.form_path.clone().unwrap_or_default();
    let c = authorize(s, sid_of(req), "upload", &uid, &uname, &role, &el).await?;

    let sftp = open_sftp(&c.conn).await.map_err(|e| {
        tracing::error!("sftp subsystem failed: {e}");
        Fail::Unhandled
    })?;
    let target = {
        let r: Result<String, ResolveErr> = async {
            let base = resolve(&sftp, &path, &c.root).await?;
            let fname = sp.filename.clone().unwrap_or_default();
            let candidate = upload_target(&c.root, &base, &fname).map_err(ResolveErr::Denied)?;
            let target = resolve(&sftp, &candidate, &c.root).await?;
            let root_resolved = resolve(&sftp, &c.root, &c.root).await?;
            if dirname(&target) != normpath(&root_resolved) {
                return Err(ResolveErr::Denied(Denied(target)));
            }
            Ok(target)
        }
        .await;
        match r {
            Ok(t) => t,
            Err(ResolveErr::Denied(d)) => return Err(deny_path(&c, s, "upload", &d.0).await),
            Err(ResolveErr::Other(_)) => return Err(Fail::Unhandled),
        }
    };
    if sp.oversize {
        // Refused before the remote file is touched (Python leaves a truncated 1 GiB file behind).
        fail_row(
            &c,
            s,
            "upload",
            json!({"path": target, "reason": "exceeds upload limit"}),
        )
        .await;
        return http(
            413,
            format!(
                "upload exceeds the {} GiB limit",
                MAX_TRANSFER_BYTES / (1024 * 1024 * 1024)
            ),
        );
    }
    let written: Result<u64, String> = async {
        let mut f = sftp
            .open_with_flags(
                target.clone(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
            .map_err(sftp_err)?;
        let mut src = tokio::fs::File::open(&sp.path)
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; CHUNK];
        let mut total = 0u64;
        loop {
            let n = src.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            total += n as u64;
            f.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
        }
        f.shutdown().await.map_err(|e| e.to_string())?;
        Ok(total)
    }
    .await;
    let _ = sftp.close().await;
    let written = match written {
        Ok(w) => w,
        Err(e) => {
            fail_row(
                &c,
                s,
                "upload",
                json!({"path": target, "error": trunc200(&e)}),
            )
            .await;
            return http(400, format!("upload failed: {e}"));
        }
    };
    ok_row(
        &c,
        s,
        "upload",
        json!({"path": target, "bytes": written, "host_name": c.sess.host_name}),
        true,
    )
    .await?;
    Ok(json_ok(201, json!({"path": target, "bytes": written})))
}

// ---------------------------------------------------------------- mkdir / rename / rm

/// The request model: validate the JSON object into its required string fields.
fn model_fields(body: &Body_, names: &[&str]) -> Res<Vec<String>> {
    if let Some(e) = fapi::model_input_error(body) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(obj)) = body else {
        return Err(Fail::Unhandled);
    };
    let mut f = Fields::new(obj);
    let vals: Vec<Option<String>> = names.iter().map(|n| f.req_str(n, None, None)).collect();
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    Ok(vals.into_iter().map(|v| v.unwrap_or_default()).collect())
}

pub async fn mkdir(s: &S, req: &Req, raw: axum::body::Bytes) -> Res<Response> {
    let body = fapi::read_body(&req.headers, &raw)?;
    let (uid, uname, role, el) = deps(s, req)?;
    let p = model_fields(&body, &["path"])?;
    let c = authorize(s, sid_of(req), "sftp", &uid, &uname, &role, &el).await?;
    let sftp = open_sftp(&c.conn).await.map_err(|_| Fail::Unhandled)?;
    let target = match resolve(&sftp, &p[0], &c.root).await {
        Ok(t) => t,
        Err(ResolveErr::Denied(d)) => return Err(deny_path(&c, s, "mkdir", &d.0).await),
        Err(ResolveErr::Other(_)) => return Err(Fail::Unhandled),
    };
    if let Err(e) = sftp.create_dir(target.clone()).await {
        let e = sftp_err(e);
        fail_row(&c, s, "mkdir", json!({"path": target, "error": trunc200(&e)})).await;
        return http(400, format!("mkdir failed: {e}"));
    }
    let _ = sftp.close().await;
    ok_row(
        &c,
        s,
        "mkdir",
        json!({"path": target, "host_name": c.sess.host_name}),
        false,
    )
    .await?;
    Ok(json_ok(201, json!({"path": target})))
}

pub async fn rename(s: &S, req: &Req, raw: axum::body::Bytes) -> Res<Response> {
    let body = fapi::read_body(&req.headers, &raw)?;
    let (uid, uname, role, el) = deps(s, req)?;
    let p = model_fields(&body, &["path", "new_path"])?;
    let c = authorize(s, sid_of(req), "sftp", &uid, &uname, &role, &el).await?;
    let sftp = open_sftp(&c.conn).await.map_err(|_| Fail::Unhandled)?;
    let (src, dst) = {
        let r: Result<(String, String), ResolveErr> = async {
            let a = resolve(&sftp, &p[0], &c.root).await?;
            let b = resolve(&sftp, &p[1], &c.root).await?;
            Ok((a, b))
        }
        .await;
        match r {
            Ok(x) => x,
            Err(ResolveErr::Denied(d)) => return Err(deny_path(&c, s, "rename", &d.0).await),
            Err(ResolveErr::Other(_)) => return Err(Fail::Unhandled),
        }
    };
    if let Err(e) = sftp.rename(src.clone(), dst.clone()).await {
        let e = sftp_err(e);
        fail_row(
            &c,
            s,
            "rename",
            json!({"from": src, "to": dst, "error": trunc200(&e)}),
        )
        .await;
        return http(400, format!("rename failed: {e}"));
    }
    let _ = sftp.close().await;
    ok_row(
        &c,
        s,
        "rename",
        json!({"from": src, "to": dst, "host_name": c.sess.host_name}),
        false,
    )
    .await?;
    Ok(json_ok(200, json!({"path": dst})))
}

pub async fn remove(s: &S, req: &Req) -> Res<Response> {
    let (uid, uname, role, el) = deps(s, req)?;
    let mut errs = vec![];
    let path = req.q("path");
    if path.is_none() {
        errs.push(fapi::missing_query("path"));
    }
    let is_dir = match req.q("is_dir") {
        None => false,
        Some(v) => match fapi::check_bool(
            &Value::String(v),
            vec![json!("query"), json!("is_dir")],
        ) {
            Ok(b) => b,
            Err(e) => {
                errs.push(e);
                false
            }
        },
    };
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    let path = path.unwrap_or_default();
    let c = authorize(s, sid_of(req), "sftp", &uid, &uname, &role, &el).await?;
    let sftp = open_sftp(&c.conn).await.map_err(|_| Fail::Unhandled)?;
    let target = match resolve(&sftp, &path, &c.root).await {
        Ok(t) => t,
        Err(ResolveErr::Denied(d)) => return Err(deny_path(&c, s, "delete", &d.0).await),
        Err(ResolveErr::Other(_)) => return Err(Fail::Unhandled),
    };
    let r = if is_dir {
        sftp.remove_dir(target.clone()).await
    } else {
        sftp.remove_file(target.clone()).await
    };
    if let Err(e) = r {
        let e = sftp_err(e);
        fail_row(&c, s, "delete", json!({"path": target, "error": trunc200(&e)})).await;
        return http(400, format!("delete failed: {e}"));
    }
    let _ = sftp.close().await;
    ok_row(
        &c,
        s,
        "delete",
        json!({"path": target, "is_dir": is_dir, "host_name": c.sess.host_name}),
        true,
    )
    .await?;
    Ok(json_ok(200, json!({"path": target})))
}

#[allow(dead_code)]
fn _unused(_: &Value) -> String {
    py_str(&Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posixpath_matches_python() {
        assert_eq!(normpath("/tmp/../etc"), "/etc");
        assert_eq!(normpath("//a//b/./c/"), "//a/b/c");
        assert_eq!(normpath("///a"), "/a");
        assert_eq!(normpath(""), ".");
        assert_eq!(normpath("a/../.."), "..");
        assert_eq!(normpath("/.."), "/");
        assert_eq!(join("/tmp", "x"), "/tmp/x");
        assert_eq!(join("/tmp", ""), "/tmp/");
        assert_eq!(join("/tmp", "/etc"), "/etc");
        assert_eq!(dirname("/tmp/"), "/tmp");
        assert_eq!(dirname("/tmp/a"), "/tmp");
        assert_eq!(dirname("/a"), "/");
        assert_eq!(dirname("a"), "");
        assert_eq!(basename("/tmp/"), "");
        assert_eq!(basename("/tmp/a.txt"), "a.txt");
    }

    #[test]
    fn root_containment_is_componentwise() {
        assert!(within_root("/tmp", "/tmp"));
        assert!(within_root("/tmp/x/y", "/tmp"));
        assert!(!within_root("/tmpevil", "/tmp"));
        assert!(!within_root("/etc", "/tmp"));
        assert!(within_root("/anything", "/"));
    }

    #[test]
    fn upload_lands_only_in_the_root() {
        assert_eq!(upload_target("/tmp", "/tmp", "a.txt").unwrap(), "/tmp/a.txt");
        assert_eq!(upload_target("/tmp", "/tmp", "../../etc/passwd").unwrap(), "/tmp/passwd");
        assert_eq!(upload_target("/tmp", "/tmp", "").unwrap(), "/tmp/upload");
        assert!(upload_target("/tmp", "/tmp/sub", "a").is_err());
        assert!(upload_target("/tmp", "/tmp", "dir/").is_err());
        assert!(upload_target("/tmp", "/tmp", "..").is_err());
    }

    #[test]
    fn filemode_like_stat() {
        assert_eq!(filemode(0o100644), "-rw-r--r--");
        assert_eq!(filemode(0o040755), "drwxr-xr-x");
        assert_eq!(filemode(0o041777), "drwxrwxrwt");
        assert_eq!(filemode(0o104755), "-rwsr-xr-x");
        assert_eq!(filemode(0), "");
    }
}
