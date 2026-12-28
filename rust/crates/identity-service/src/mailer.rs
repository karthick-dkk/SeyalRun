//! app/mailer.py: outbound mail for MFA codes and notifications: SMTP AUTH (optional STARTTLS) or
//! Microsoft Graph, chosen by the singleton za_mail_settings row.
//!
//! The SMTP client is a small one over tokio. STARTTLS verifies the server certificate chain and
//! host name (`ssl.create_default_context()` in Python) unless the admin turned `smtp_tls_verify`
//! off. Trust anchors: the system bundle plus `SSL_CERT_FILE`, the places OpenSSL reads.

use crate::{fapi::Res, vault, S};
use base64::Engine;
use chrono::{DateTime, Utc};
use sqlx::Row;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};

#[derive(Debug)]
pub struct MailError(pub String);

impl std::fmt::Display for MailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One za_mail_settings row (ZAMailSettings).
#[derive(Clone, Debug, PartialEq)]
pub struct MailSettings {
    pub provider: String,
    pub enabled: bool,
    pub from_address: String,
    pub from_name: String,
    pub smtp_host: String,
    pub smtp_port: i32,
    pub smtp_username: String,
    pub smtp_password: String,
    pub smtp_password_dek: Option<String>,
    pub smtp_use_tls: bool,
    pub smtp_tls_verify: bool,
    pub graph_tenant_id: String,
    pub graph_client_id: String,
    pub graph_client_secret: String,
    pub graph_client_secret_dek: Option<String>,
    pub graph_sender_upn: String,
    pub updated_at: Option<DateTime<Utc>>,
}

impl MailSettings {
    pub fn defaults() -> Self {
        MailSettings {
            provider: String::new(),
            enabled: false,
            from_address: String::new(),
            from_name: String::new(),
            smtp_host: String::new(),
            smtp_port: 587,
            smtp_username: String::new(),
            smtp_password: String::new(),
            smtp_password_dek: None,
            smtp_use_tls: true,
            smtp_tls_verify: true,
            graph_tenant_id: String::new(),
            graph_client_id: String::new(),
            graph_client_secret: String::new(),
            graph_client_secret_dek: None,
            graph_sender_upn: String::new(),
            updated_at: None,
        }
    }
}

const COLS: &str = "provider, enabled, from_address, from_name, smtp_host, smtp_port, smtp_username, smtp_password, smtp_password_dek, smtp_use_tls, smtp_tls_verify, graph_tenant_id, graph_client_id, graph_client_secret, graph_client_secret_dek, graph_sender_upn, updated_at";

fn from_row(r: &sqlx::postgres::PgRow) -> Result<MailSettings, sqlx::Error> {
    Ok(MailSettings {
        provider: r.try_get("provider")?,
        enabled: r.try_get("enabled")?,
        from_address: r.try_get("from_address")?,
        from_name: r.try_get("from_name")?,
        smtp_host: r.try_get("smtp_host")?,
        smtp_port: r.try_get("smtp_port")?,
        smtp_username: r.try_get("smtp_username")?,
        smtp_password: r.try_get("smtp_password")?,
        smtp_password_dek: r.try_get("smtp_password_dek")?,
        smtp_use_tls: r.try_get("smtp_use_tls")?,
        smtp_tls_verify: r.try_get("smtp_tls_verify")?,
        graph_tenant_id: r.try_get("graph_tenant_id")?,
        graph_client_id: r.try_get("graph_client_id")?,
        graph_client_secret: r.try_get("graph_client_secret")?,
        graph_client_secret_dek: r.try_get("graph_client_secret_dek")?,
        graph_sender_upn: r.try_get("graph_sender_upn")?,
        updated_at: r.try_get("updated_at")?,
    })
}

/// `get_mail_settings`: the singleton row, created with defaults on first use.
pub async fn get_mail_settings(s: &S) -> Res<MailSettings> {
    let q = format!("SELECT {COLS} FROM za_mail_settings LIMIT 1");
    if let Some(r) = sqlx::query(&q).fetch_optional(&s.db).await? {
        return Ok(from_row(&r)?);
    }
    sqlx::query(
        "INSERT INTO za_mail_settings (id, provider, enabled, from_address, from_name, smtp_host, smtp_port, smtp_username, smtp_password, smtp_use_tls, smtp_tls_verify, graph_tenant_id, graph_client_id, graph_client_secret, graph_sender_upn, updated_at) \
         VALUES (1,'',false,'','','',587,'','',true,true,'','','','',now())",
    )
    .execute(&s.db)
    .await?;
    let r = sqlx::query(&q).fetch_one(&s.db).await?;
    Ok(from_row(&r)?)
}

/// `send_mail(session, to, subject, body, html=None, reply_to=None)`.
pub async fn send_mail(
    s: &S,
    to: &str,
    subject: &str,
    body: &str,
    html: Option<&str>,
    reply_to: Option<&str>,
) -> Result<(), MailError> {
    let cfg = match get_mail_settings(s).await {
        Ok(c) => c,
        Err(_) => {
            // Python lets the SQLAlchemy error escape (a 500); MailError is the only error type here.
            return Err(MailError("mail settings could not be read".into()));
        }
    };
    send_mail_with_settings(s, &cfg, to, subject, body, html, reply_to).await
}

pub async fn send_mail_with_settings(
    s: &S,
    cfg: &MailSettings,
    to: &str,
    subject: &str,
    body: &str,
    html: Option<&str>,
    reply_to: Option<&str>,
) -> Result<(), MailError> {
    if !cfg.enabled || cfg.provider.is_empty() {
        return Err(MailError("mail delivery is not configured".into()));
    }
    // A header value must not carry a line break (header injection): splitlines + join.
    let subject = py_splitlines(subject).join(" ");
    if let Some(rt) = reply_to.filter(|r| !r.is_empty()) {
        if rt.contains('\n') || rt.contains('\r') {
            return Err(MailError("invalid reply-to address".into()));
        }
    }
    let reply_to = reply_to.filter(|r| !r.is_empty());
    let html = html.filter(|h| !h.is_empty());
    match cfg.provider.as_str() {
        "smtp" => send_smtp(s, cfg, to, &subject, body, html, reply_to).await,
        "graph" => send_graph(s, cfg, to, &subject, body, html, reply_to).await,
        other => Err(MailError(format!(
            "unknown mail provider: {}",
            crate::pyval::py_repr(&serde_json::Value::String(other.to_string()))
        ))),
    }
}

/// `str.splitlines()` (line boundaries Python knows).
fn py_splitlines(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\r' => {
                if it.peek() == Some(&'\n') {
                    it.next();
                }
                out.push(std::mem::take(&mut cur));
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                out.push(std::mem::take(&mut cur))
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `_open_or_blank`.
async fn open_or_blank(s: &S, v: &str, dek: Option<&str>) -> Result<String, MailError> {
    if v.is_empty() {
        return Ok(String::new());
    }
    match vault::open_field(s, v, dek).await {
        Ok(p) => Ok(p),
        Err(e @ (vault::VaultErr::Sealed | vault::VaultErr::Unavailable(_))) => Err(MailError(format!(
            "mail credentials cannot be read: {}",
            match e {
                vault::VaultErr::Sealed => "the vault is sealed".to_string(),
                vault::VaultErr::Unavailable(m) => m,
                vault::VaultErr::Other(m) => m,
            }
        ))),
        Err(_) => Ok(String::new()),
    }
}

// ------------------------------------------------------------------ MIME (email.mime, compat32)

fn b64_body(bytes: &[u8]) -> String {
    let e = base64::engine::general_purpose::STANDARD;
    let mut out = String::new();
    for chunk in bytes.chunks(57) {
        out.push_str(&e.encode(chunk));
        out.push('\n');
    }
    out
}

/// Python compat32 header value: ASCII as is; otherwise one `=?utf-8?q|b?...?=` word, whichever
/// is shorter (Charset.header_encode with SHORTEST).
fn header_value(v: &str) -> String {
    if v.is_ascii() {
        return v.to_string();
    }
    let bytes = v.as_bytes();
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-!*+/".contains(&b);
    let qlen: usize = bytes.iter().map(|&b| if safe(b) || b == b' ' { 1 } else { 3 }).sum();
    let blen = 4 * bytes.len().div_ceil(3);
    if blen < qlen {
        format!(
            "=?utf-8?b?{}?=",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        )
    } else {
        let mut q = String::new();
        for &b in bytes {
            if b == b' ' {
                q.push('_');
            } else if safe(b) {
                q.push(b as char);
            } else {
                q.push_str(&format!("={b:02X}"));
            }
        }
        format!("=?utf-8?q?{q}?=")
    }
}

/// `email.header.Header.encode` for one header value: line breaks inside the value are kept as
/// continuation lines, and a line that would read as a header of its own is refused
/// (`_embedded_header`: `\n[^ \t]+:`), with Python's message.
fn checked_header(v: &str) -> Result<String, String> {
    if !v.contains(['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}']) {
        return Ok(header_value(v));
    }
    let enc = py_splitlines(v)
        .iter()
        .map(|l| header_value(l))
        .collect::<Vec<_>>()
        .join("\n");
    let c: Vec<char> = enc.chars().collect();
    for (i, ch) in c.iter().enumerate() {
        if *ch != '\n' {
            continue;
        }
        // `[^ \t]+:` is greedy over ':' too: any later ':' reached without a space or tab matches
        let mut k = i + 1;
        let mut seen = false;
        while k < c.len() && c[k] != ' ' && c[k] != '\t' {
            if c[k] == ':' && k > i + 1 {
                seen = true;
            }
            k += 1;
        }
        if seen {
            return Err(format!(
                "header value appears to contain an embedded header: {}",
                py_repr_str(&enc)
            ));
        }
    }
    Ok(enc)
}

/// `str.encode('ascii')` failing: the text of Python's UnicodeEncodeError (positions are code points).
fn ascii_encode_err(s: &str) -> Option<String> {
    let c: Vec<char> = s.chars().collect();
    let start = c.iter().position(|ch| !ch.is_ascii())?;
    let mut end = start;
    while end + 1 < c.len() && !c[end + 1].is_ascii() {
        end += 1;
    }
    Some(if end == start {
        let ch = c[start] as u32;
        let esc = if ch < 0x100 {
            format!("\\x{ch:02x}")
        } else if ch < 0x10000 {
            format!("\\u{ch:04x}")
        } else {
            format!("\\U{ch:08x}")
        };
        format!("'ascii' codec can't encode character '{esc}' in position {start}: ordinal not in range(128)")
    } else {
        format!("'ascii' codec can't encode characters in position {start}-{end}: ordinal not in range(128)")
    })
}

fn text_part(subtype: &str, body: &str) -> String {
    format!(
        "Content-Type: text/{subtype}; charset=\"utf-8\"\nMIME-Version: 1.0\nContent-Transfer-Encoding: base64\n\n{}",
        b64_body(body.as_bytes())
    )
}

fn py_repr_str(s: &str) -> String {
    crate::pyval::py_repr(&serde_json::Value::String(s.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub fn build_message(
    from_name: &str,
    from_address: &str,
    to: &str,
    subject: &str,
    body: &str,
    html: Option<&str>,
    reply_to: Option<&str>,
    boundary_seed: u64,
) -> Result<String, String> {
    let from = if from_name.is_empty() {
        from_address.to_string()
    } else {
        format!("{from_name} <{from_address}>")
    };
    // Headers in the order the generator writes them; the first bad one raises.
    let mut hdr = String::new();
    if let Some(r) = reply_to {
        hdr.push_str(&format!("Reply-To: {}\n", checked_header(r)?));
    }
    hdr.push_str(&format!("Subject: {}\n", checked_header(subject)?));
    hdr.push_str(&format!("From: {}\n", checked_header(&from)?));
    hdr.push_str(&format!("To: {}\n", checked_header(to)?));
    Ok(match html {
        Some(h) => {
            let b = format!("==============={boundary_seed}==");
            format!(
                "Content-Type: multipart/alternative; boundary=\"{b}\"\nMIME-Version: 1.0\n{hdr}\n--{b}\n{}\n--{b}\n{}\n--{b}--\n",
                text_part("plain", body),
                text_part("html", h)
            )
        }
        None => format!(
            "Content-Type: text/plain; charset=\"utf-8\"\nMIME-Version: 1.0\nContent-Transfer-Encoding: base64\n{hdr}\n{}",
            b64_body(body.as_bytes())
        ),
    })
}

// ------------------------------------------------------------------ SMTP

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Conn {
    io: BufReader<Box<dyn Io>>,
}

impl Conn {
    async fn send(&mut self, line: &str) -> Result<(), String> {
        let w = self.io.get_mut();
        w.write_all(format!("{line}\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        w.flush().await.map_err(|e| e.to_string())
    }
    /// A (possibly multi-line) reply: (code, text lines joined by \n).
    async fn reply(&mut self) -> Result<(u32, String), String> {
        let mut text = Vec::new();
        loop {
            let mut line = String::new();
            let n = self.io.read_line(&mut line).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("Connection unexpectedly closed".into());
            }
            let l = line.trim_end_matches(['\r', '\n']);
            if l.len() < 3 {
                return Err(format!("Malformed SMTP response: {l}"));
            }
            let code: u32 = l[..3].parse().map_err(|_| format!("Malformed SMTP response: {l}"))?;
            text.push(l.get(4..).unwrap_or("").to_string());
            if l.as_bytes().get(3) != Some(&b'-') {
                return Ok((code, text.join("\n")));
            }
        }
    }
}

fn bytes_repr(s: &str) -> String {
    let mut o = String::from("b'");
    for b in s.bytes() {
        match b {
            b'\\' => o.push_str("\\\\"),
            b'\'' => o.push_str("\\'"),
            b'\n' => o.push_str("\\n"),
            b'\r' => o.push_str("\\r"),
            b'\t' => o.push_str("\\t"),
            0x20..=0x7e => o.push(b as char),
            _ => o.push_str(&format!("\\x{b:02x}")),
        }
    }
    o.push('\'');
    o
}

#[derive(Debug)]
struct AcceptAny;
impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _t: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

const TLS_VERIFY_FAILED: &str = "server certificate verification failed";

/// Where OpenSSL (Python's `ssl.create_default_context()`) finds its trust anchors on the images
/// this runs in.
const SYSTEM_CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Trust anchors from the system bundle plus `SSL_CERT_FILE`. An unreadable file adds nothing.
fn load_roots(paths: &[String]) -> rustls::RootCertStore {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    for p in paths {
        if let Ok(it) = CertificateDer::pem_file_iter(p) {
            roots.add_parsable_certificates(it.flatten());
        }
    }
    roots
}

fn ca_paths() -> Vec<String> {
    let mut v = vec![SYSTEM_CA_BUNDLE.to_string()];
    if let Some(f) = std::env::var("SSL_CERT_FILE").ok().filter(|f| !f.is_empty()) {
        v.push(f);
    }
    v
}

/// `tls_context(verify)`: verifying by default; `verify = false` accepts any certificate.
fn tls_client_config(verify: bool) -> Result<rustls::ClientConfig, String> {
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    if !verify {
        return Ok(b
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth());
    }
    let roots = load_roots(&ca_paths());
    if roots.is_empty() {
        // Fail closed: nothing to verify against is not a reason to stop verifying.
        return Err(format!("{TLS_VERIFY_FAILED}: no trusted CA certificates are installed"));
    }
    Ok(b.with_root_certificates(roots).with_no_client_auth())
}

/// `tls_verify_error`: one fixed sentence per outcome, the same ones Python uses.
fn cert_error_text(e: &rustls::CertificateError) -> String {
    use rustls::CertificateError as C;
    let why = match e {
        C::NotValidForName | C::NotValidForNameContext { .. } => "the certificate does not match the server name",
        C::Expired | C::ExpiredContext { .. } => "the certificate has expired",
        C::NotValidYet | C::NotValidYetContext { .. } => "the certificate is not yet valid",
        C::UnknownIssuer => "the certificate is not issued by a trusted authority",
        _ => "the certificate is not valid",
    };
    format!("{TLS_VERIFY_FAILED}: {why}")
}

fn tls_error_text(e: &std::io::Error) -> String {
    match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::InvalidCertificate(c)) => cert_error_text(c),
        _ => e.to_string(),
    }
}

fn io_msg(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => "[Errno 111] Connection refused".into(),
        std::io::ErrorKind::TimedOut => "timed out".into(),
        _ => {
            let m = e.to_string();
            if m.contains("Name or service not known") || m.contains("failed to lookup") {
                "[Errno -2] Name or service not known".into()
            } else {
                m
            }
        }
    }
}

/// The whole smtplib conversation; Err = text of the exception Python would have raised.
async fn smtp_dialog(
    cfg: &MailSettings,
    password: &str,
    to: &str,
    build: impl FnOnce() -> Result<String, String> + Send,
) -> Result<(), String> {
    let addr = format!("{}:{}", cfg.smtp_host, cfg.smtp_port);
    let tcp = match tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(&addr)).await {
        Err(_) => return Err("timed out".into()),
        Ok(Err(e)) => return Err(io_msg(&e)),
        Ok(Ok(t)) => t,
    };
    let mut conn = Conn { io: BufReader::new(Box::new(tcp)) };
    let step = Duration::from_secs(15);
    // smtplib.SMTP(host, port): connect and read the greeting; a bad greeting closes without QUIT.
    let (code, text) = match tokio::time::timeout(step, conn.reply()).await {
        Err(_) => return Err("timed out".into()),
        Ok(r) => r?,
    };
    if code != 220 {
        return Err(format!("({code}, {})", bytes_repr(&text)));
    }
    // The `with` block: whatever is raised inside it, __exit__ still sends QUIT.
    let r = smtp_session(&mut conn, cfg, password, to, build).await;
    conn.send("QUIT").await.ok();
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.reply()).await;
    r
}

async fn smtp_session(
    c: &mut Conn,
    cfg: &MailSettings,
    password: &str,
    to: &str,
    build: impl FnOnce() -> Result<String, String> + Send,
) -> Result<(), String> {
    let step = Duration::from_secs(15);
    macro_rules! rd {
        () => {
            match tokio::time::timeout(step, c.reply()).await {
                Err(_) => return Err("timed out".into()),
                Ok(r) => r?,
            }
        };
    }
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into());
    c.send(&format!("EHLO {host}")).await?;
    let (mut code, mut text) = rd!();
    if code == 500 || code == 502 || code == 503 {
        // smtplib falls back to HELO
        c.send(&format!("HELO {host}")).await?;
        (code, text) = rd!();
    }
    if code != 250 {
        return Err("Connection unexpectedly closed".into());
    }
    let mut features = text.to_lowercase();
    if cfg.smtp_use_tls {
        if !features.lines().any(|l| l.trim() == "starttls") {
            return Err("STARTTLS extension not supported by server.".into());
        }
        c.send("STARTTLS").await?;
        let (code, text) = rd!();
        if code != 220 {
            return Err(format!("({code}, {})", bytes_repr(&text)));
        }
        let tls_cfg = tls_client_config(cfg.smtp_tls_verify)?;
        let name = rustls::pki_types::ServerName::try_from(cfg.smtp_host.clone())
            .map_err(|e| e.to_string())?;
        let parked: Box<dyn Io> = Box::new(tokio::io::duplex(1).0);
        let inner = std::mem::replace(&mut c.io, BufReader::new(parked)).into_inner();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
            .connect(name, inner)
            .await
            .map_err(|e| tls_error_text(&e))?;
        *c = Conn { io: BufReader::new(Box::new(tls)) };
        c.send(&format!("EHLO {host}")).await?;
        let (code, text) = rd!();
        if code != 250 {
            return Err("Connection unexpectedly closed".into());
        }
        features = text.to_lowercase();
    }
    if !cfg.smtp_username.is_empty() {
        let auth_line = features
            .lines()
            .find(|l| l.trim_start().starts_with("auth"))
            .map(|l| l.trim_start()[4..].replace('=', " "));
        let Some(auth_line) = auth_line else {
            return Err("SMTP AUTH extension not supported by server.".into());
        };
        let methods: Vec<&str> = auth_line.split_whitespace().collect();
        let e = base64::engine::general_purpose::STANDARD;
        // smtplib.login: each advertised method in its order of preference (CRAM-MD5 is not
        // implemented here, see README), the next one after an authentication error; an
        // encoding error is not an authentication error and ends the attempt.
        let mut last: Option<String> = None;
        let mut done = false;
        for m in ["plain", "login"] {
            if !methods.contains(&m) {
                continue;
            }
            let (code, text);
            if m == "plain" {
                let raw = format!("\0{}\0{}", cfg.smtp_username, password);
                if let Some(err) = ascii_encode_err(&raw) {
                    return Err(err);
                }
                c.send(&format!("AUTH PLAIN {}", e.encode(raw))).await?;
                (code, text) = rd!();
            } else {
                if let Some(err) = ascii_encode_err(&cfg.smtp_username) {
                    return Err(err);
                }
                c.send(&format!("AUTH LOGIN {}", e.encode(&cfg.smtp_username))).await?;
                let (c1, t1) = rd!();
                if c1 == 334 {
                    if let Some(err) = ascii_encode_err(password) {
                        return Err(err);
                    }
                    c.send(&e.encode(password)).await?;
                    (code, text) = rd!();
                } else {
                    (code, text) = (c1, t1);
                }
            }
            if code == 235 || code == 503 {
                done = true;
                break;
            }
            last = Some(format!("({code}, {})", bytes_repr(&text)));
        }
        if !done {
            return Err(last.unwrap_or_else(|| "No suitable authentication method found.".into()));
        }
    }
    // msg.as_string() is evaluated here, as the argument of sendmail(); sendmail then encodes it.
    let msg = build()?;
    let msg = msg.as_str();
    if let Some(err) = ascii_encode_err(msg) {
        return Err(err);
    }
    if let Some(err) = ascii_encode_err(&format!("mail FROM:<{}>", cfg.from_address)) {
        return Err(err);
    }
    c.send(&format!("mail FROM:<{}>", cfg.from_address)).await?;
    let (code, text) = rd!();
    if code != 250 {
        c.send("rset").await.ok();
        return Err(format!("({code}, {}, {})", bytes_repr(&text), py_repr_str(&cfg.from_address)));
    }
    if let Some(err) = ascii_encode_err(&format!("rcpt TO:<{to}>")) {
        return Err(err);
    }
    c.send(&format!("rcpt TO:<{to}>")).await?;
    let (code, text) = rd!();
    if code != 250 && code != 251 {
        c.send("rset").await.ok();
        return Err(format!(
            "{{{}: ({code}, {})}}",
            py_repr_str(to),
            bytes_repr(&text)
        ));
    }
    c.send("data").await?;
    let (code, text) = rd!();
    if code != 354 {
        return Err(format!("({code}, {})", bytes_repr(&text)));
    }
    // _fix_eols + dot-stuffing + terminator
    let mut data = String::new();
    for l in msg.split('\n') {
        data.push_str(&l.replace('\r', ""));
        data.push_str("\r\n");
    }
    // msg ends with \n -> split leaves a final empty item: drop the extra CRLF
    if msg.ends_with('\n') {
        data.truncate(data.len() - 2);
    }
    let mut q = String::new();
    for (i, l) in data.split("\r\n").enumerate() {
        if i > 0 {
            q.push_str("\r\n");
        }
        if l.starts_with('.') {
            q.push('.');
        }
        q.push_str(l);
    }
    if !q.ends_with("\r\n") {
        q.push_str("\r\n");
    }
    q.push_str(".\r\n");
    {
        let w = c.io.get_mut();
        w.write_all(q.as_bytes()).await.map_err(|e| e.to_string())?;
        w.flush().await.map_err(|e| e.to_string())?;
    }
    let (code, text) = rd!();
    if code != 250 {
        return Err(format!("({code}, {})", bytes_repr(&text)));
    }
    Ok(())
}

async fn send_smtp(
    s: &S,
    cfg: &MailSettings,
    to: &str,
    subject: &str,
    body: &str,
    html: Option<&str>,
    reply_to: Option<&str>,
) -> Result<(), MailError> {
    let password = open_or_blank(s, &cfg.smtp_password, cfg.smtp_password_dek.as_deref()).await?;
    let seed: u64 = rand::Rng::gen_range(&mut rand::rngs::OsRng, 0..(1u64 << 63));
    let build = || build_message(&cfg.from_name, &cfg.from_address, to, subject, body, html, reply_to, seed);
    smtp_dialog(cfg, &password, to, build)
        .await
        .map_err(|e| MailError(format!("SMTP send failed: {e}")))
}

// ------------------------------------------------------------------ Graph

async fn send_graph(
    s: &S,
    cfg: &MailSettings,
    to: &str,
    subject: &str,
    body: &str,
    html: Option<&str>,
    reply_to: Option<&str>,
) -> Result<(), MailError> {
    let secret = open_or_blank(s, &cfg.graph_client_secret, cfg.graph_client_secret_dek.as_deref()).await?;
    let token_url = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        cfg.graph_tenant_id
    );
    let send_url = format!(
        "https://graph.microsoft.com/v1.0/users/{}/sendMail",
        cfg.graph_sender_upn
    );
    graph_exchange(s, cfg, &secret, &token_url, &send_url, to, subject, body, html, reply_to).await
}

/// URLs are parameters so a test can point them at a stub.
#[allow(clippy::too_many_arguments)]
pub async fn graph_exchange(
    s: &S,
    cfg: &MailSettings,
    secret: &str,
    token_url: &str,
    send_url: &str,
    to: &str,
    subject: &str,
    body: &str,
    html: Option<&str>,
    reply_to: Option<&str>,
) -> Result<(), MailError> {
    let fail = |m: String| MailError(format!("Graph send failed: {m}"));
    let http = &s.http;
    let tok = http
        .post(token_url)
        .timeout(Duration::from_secs(15))
        .form(&[
            ("client_id", cfg.graph_client_id.as_str()),
            ("client_secret", secret),
            ("scope", "https://graph.microsoft.com/.default"),
            ("grant_type", "client_credentials"),
        ])
        .send()
        .await
        .map_err(|e| fail(e.to_string()))?;
    if !tok.status().is_success() {
        let st = tok.status().as_u16();
        return Err(fail(format!("{st} {}", tok.text().await.unwrap_or_default())));
    }
    let tj: serde_json::Value = tok.json().await.map_err(|e| fail(e.to_string()))?;
    let access = tj
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| fail("'access_token'".into()))?
        .to_string();
    let mut message = serde_json::json!({
        "subject": subject,
        "body": match html { Some(h) => serde_json::json!({"contentType": "HTML", "content": h}),
                              None => serde_json::json!({"contentType": "Text", "content": body}) },
        "toRecipients": [{"emailAddress": {"address": to}}],
    });
    if let Some(r) = reply_to {
        message["replyTo"] = serde_json::json!([{"emailAddress": {"address": r}}]);
    }
    let resp = http
        .post(send_url)
        .timeout(Duration::from_secs(15))
        .bearer_auth(access)
        .json(&serde_json::json!({"message": message, "saveToSentItems": false}))
        .send()
        .await
        .map_err(|e| fail(e.to_string()))?;
    if !resp.status().is_success() {
        let st = resp.status().as_u16();
        return Err(fail(format!("{st} {}", resp.text().await.unwrap_or_default())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::CertificateError as C;

    #[test]
    fn verification_is_on_by_default() {
        assert!(MailSettings::defaults().smtp_tls_verify);
    }

    #[test]
    fn certificate_errors_use_the_shared_wording() {
        let t = |e: C| cert_error_text(&e);
        assert_eq!(t(C::UnknownIssuer), "server certificate verification failed: the certificate is not issued by a trusted authority");
        assert_eq!(t(C::NotValidForName), "server certificate verification failed: the certificate does not match the server name");
        assert_eq!(t(C::Expired), "server certificate verification failed: the certificate has expired");
        assert_eq!(t(C::NotValidYet), "server certificate verification failed: the certificate is not yet valid");
        assert_eq!(t(C::BadSignature), "server certificate verification failed: the certificate is not valid");
    }

    #[test]
    fn a_certificate_failure_inside_an_io_error_is_recognised() {
        let e = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(C::UnknownIssuer),
        );
        assert!(tls_error_text(&e).ends_with("not issued by a trusted authority"));
        let other = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
        assert_eq!(tls_error_text(&other), "eof");
    }

    #[test]
    fn verifying_without_any_trust_anchor_fails_closed() {
        assert!(load_roots(&["/nonexistent/ca.pem".to_string()]).is_empty());
        // the opt-out never needs a trust store
        assert!(tls_client_config(false).is_ok());
    }

    #[test]
    fn the_system_bundle_loads_where_it_exists() {
        if std::path::Path::new(SYSTEM_CA_BUNDLE).exists() {
            assert!(!load_roots(&[SYSTEM_CA_BUNDLE.to_string()]).is_empty());
            assert!(tls_client_config(true).is_ok());
        }
    }
}
