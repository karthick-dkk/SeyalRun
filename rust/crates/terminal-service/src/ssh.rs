//! Outbound SSH: connect (through a ProxyJump chain), authenticate, verify the host key.
//!
//! Host keys: with SSH_KNOWN_HOSTS_PATH unset the key is accepted (one startup warning), exactly
//! as the Python service does; with it set, a key that is not in the file for the LOGICAL
//! host:port (also for every hop of a chain) refuses the connection, as does an unreadable file,
//! a changed key, a @revoked key or a host certificate (no CA support: fail closed).

use russh::client::{self, AuthResult, Handler, KeyboardInteractiveAuthResponse};
use russh::keys::{ssh_key, PrivateKeyWithHashAlg};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How the target account proves itself.
pub enum Auth {
    Password(String),
    Key(Arc<ssh_key::PrivateKey>),
    /// A credential of a type this service does not use: asyncssh then just tries what it has
    /// and ends in "Permission denied".
    Nothing,
}

pub struct Client {
    host: String,
    port: u16,
    known_hosts: String,
    /// Why check_server_key refused, for the error text.
    why: Arc<Mutex<Option<String>>>,
}

#[derive(Debug)]
pub enum CErr {
    Russh(russh::Error),
}
impl From<russh::Error> for CErr {
    fn from(e: russh::Error) -> Self {
        CErr::Russh(e)
    }
}

impl Handler for Client {
    type Error = CErr;
    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if self.known_hosts.trim().is_empty() {
            return Ok(true);
        }
        let russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            *self.why.lock().unwrap() = Some("Host key is not trusted".into());
            return Ok(false);
        };
        match known_hosts_check(self.known_hosts.trim(), &self.host, self.port, key) {
            Ok(()) => Ok(true),
            Err(why) => {
                tracing::warn!("host key refused for {}:{}: {why}", self.host, self.port);
                *self.why.lock().unwrap() = Some(why);
                Ok(false)
            }
        }
    }
}

/// OpenSSH `known_hosts` matching, strict. Err carries asyncssh's wording.
pub fn known_hosts_check(
    path: &str,
    host: &str,
    port: u16,
    key: &ssh_key::PublicKey,
) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "[Errno {}] {}: '{path}'",
            e.raw_os_error().unwrap_or(0),
            match e.kind() {
                std::io::ErrorKind::NotFound => "No such file or directory".to_string(),
                std::io::ErrorKind::PermissionDenied => "Permission denied".to_string(),
                _ => e.to_string(),
            }
        )
    })?;
    let mut trusted = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut f = line.split_whitespace();
        let mut first = f.next().unwrap_or("");
        let mut marker = "";
        if first.starts_with('@') {
            marker = first;
            first = f.next().unwrap_or("");
        }
        let (Some(kt), Some(b64)) = (f.next(), f.next()) else {
            continue;
        };
        if !host_matches(first, host, port) {
            continue;
        }
        let Ok(k) = ssh_key::PublicKey::from_openssh(&format!("{kt} {b64}")) else {
            continue;
        };
        if k.key_data() != key.key_data() {
            continue;
        }
        match marker {
            "@revoked" => return Err("Host key is not trusted".into()),
            "@cert-authority" => {}
            _ => trusted = true,
        }
    }
    if trusted {
        Ok(())
    } else {
        Err("Host key is not trusted".into())
    }
}

fn host_matches(patterns: &str, host: &str, port: u16) -> bool {
    let bracketed = format!("[{host}]:{port}");
    let name = if port == 22 { host.to_string() } else { bracketed.clone() };
    let mut matched = false;
    for p in patterns.split(',') {
        let (neg, p) = match p.strip_prefix('!') {
            Some(r) => (true, r),
            None => (false, p),
        };
        let hit = if let Some(h) = p.strip_prefix("|1|") {
            hashed_match(h, &name)
        } else {
            let want = if port == 22 && p.starts_with('[') {
                bracketed.as_str()
            } else {
                name.as_str()
            };
            glob(&p.to_ascii_lowercase(), &want.to_ascii_lowercase())
        };
        if hit {
            if neg {
                return false;
            }
            matched = true;
        }
    }
    matched
}

fn hashed_match(h: &str, name: &str) -> bool {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    let eng = base64::engine::general_purpose::STANDARD;
    let Some((salt, hash)) = h.split_once('|') else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (eng.decode(salt), eng.decode(hash)) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<sha1::Sha1>::new_from_slice(&salt) else {
        return false;
    };
    mac.update(name.as_bytes());
    mac.verify_slice(&hash).is_ok()
}

/// `*` and `?` wildcards.
fn glob(p: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (p.chars().collect(), s.chars().collect());
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub struct Conn {
    pub handle: client::Handle<Client>,
    /// The ProxyJump hops this connection rides on; dropped with it.
    pub hops: Vec<client::Handle<Client>>,
}

impl Conn {
    pub async fn close(&self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        for h in &self.hops {
            let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
        }
    }
}

fn config() -> Arc<client::Config> {
    Arc::new(client::Config {
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 5,
        inactivity_timeout: None,
        ..Default::default()
    })
}

/// Connect to `host:port`, directly or through `via`, and authenticate. Err is the text the
/// operator sees after "SSH connection failed: ".
pub async fn connect(
    known_hosts: &str,
    via: Option<&client::Handle<Client>>,
    host: &str,
    port: u16,
    username: &str,
    auth: &Auth,
    timeouts: Option<(Option<u64>, u64)>,
) -> Result<client::Handle<Client>, String> {
    let why = Arc::new(Mutex::new(None));
    let handler = Client {
        host: host.to_string(),
        port,
        known_hosts: known_hosts.to_string(),
        why: why.clone(),
    };
    let fail = |e: russh::Error, why: &Arc<Mutex<Option<String>>>| -> String {
        if let Some(w) = why.lock().unwrap().clone() {
            return w;
        }
        match e {
            russh::Error::UnknownKey => "Host key is not trusted".to_string(),
            russh::Error::Disconnect => "Connection lost".to_string(),
            e => {
                let t = e.to_string();
                if t.trim().is_empty() {
                    "Connection failed".into()
                } else {
                    t
                }
            }
        }
    };
    let connecting = async {
        let mut handle = match via {
            Some(v) => {
                let ch = v
                    .channel_open_direct_tcpip(host.to_string(), port as u32, "127.0.0.1", 0)
                    .await
                    .map_err(|e| format!("Channel open failed: {e}"))?;
                client::connect_stream(config(), ch.into_stream(), handler)
                    .await
                    .map_err(|e| match e {
                        CErr::Russh(e) => fail(e, &why),
                    })?
            }
            None => {
                let stream = match timeouts.and_then(|t| t.0) {
                    Some(secs) => tokio::time::timeout(
                        Duration::from_secs(secs),
                        tokio::net::TcpStream::connect((host, port)),
                    )
                    .await
                    .map_err(|_| "Connection timed out".to_string())?,
                    None => tokio::net::TcpStream::connect((host, port)).await,
                }
                .map_err(|e| format!("{e}"))?;
                client::connect_stream(config(), stream, handler)
                    .await
                    .map_err(|e| match e {
                        CErr::Russh(e) => fail(e, &why),
                    })?
            }
        };
        authenticate(&mut handle, username, auth).await?;
        Ok::<_, String>(handle)
    };
    match timeouts {
        Some((_, login)) => tokio::time::timeout(Duration::from_secs(login), connecting)
            .await
            .map_err(|_| "Login timed out".to_string())?,
        None => connecting.await,
    }
}

async fn authenticate(
    h: &mut client::Handle<Client>,
    username: &str,
    auth: &Auth,
) -> Result<(), String> {
    let denied = || "Permission denied".to_string();
    match auth {
        Auth::Password(pw) => {
            let r = h
                .authenticate_password(username, pw.clone())
                .await
                .map_err(|e| e.to_string())?;
            if r.success() {
                return Ok(());
            }
            // asyncssh also answers keyboard-interactive with the password.
            let mut resp = h
                .authenticate_keyboard_interactive_start(username, None)
                .await
                .map_err(|e| e.to_string())?;
            for _ in 0..8 {
                match resp {
                    KeyboardInteractiveAuthResponse::Success => return Ok(()),
                    KeyboardInteractiveAuthResponse::Failure { .. } => return Err(denied()),
                    KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                        let answers = prompts.iter().map(|_| pw.clone()).collect();
                        resp = h
                            .authenticate_keyboard_interactive_respond(answers)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
            Err(denied())
        }
        Auth::Key(key) => {
            let hash = h
                .best_supported_rsa_hash()
                .await
                .map_err(|e| e.to_string())?
                .flatten();
            let r = h
                .authenticate_publickey(username, PrivateKeyWithHashAlg::new(key.clone(), hash))
                .await
                .map_err(|e| e.to_string())?;
            match r {
                AuthResult::Success => Ok(()),
                AuthResult::Failure { .. } => Err(denied()),
            }
        }
        Auth::Nothing => {
            let r = h
                .authenticate_none(username)
                .await
                .map_err(|e| e.to_string())?;
            if r.success() {
                Ok(())
            } else {
                Err(denied())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_patterns() {
        assert!(host_matches("host1", "host1", 22));
        assert!(!host_matches("host1", "host1", 2222));
        assert!(host_matches("[host1]:2222", "host1", 2222));
        assert!(!host_matches("[host1]:2222", "host1", 22));
        assert!(host_matches("*.example.com,!bad.example.com", "a.example.com", 22));
        assert!(!host_matches("*.example.com,!bad.example.com", "bad.example.com", 22));
        assert!(host_matches("HOST1", "host1", 22));
        assert!(!host_matches("host1", "host10", 22));
    }
}
