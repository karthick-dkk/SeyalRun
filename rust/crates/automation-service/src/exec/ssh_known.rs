//! asyncssh's known_hosts handling (asyncssh/known_hosts.py + pattern.py) as the Python
//! service uses it: `known_hosts=<path>` means strict verification against that file.

use super::ssh::SshError;
use super::ssh_keys::a2b_base64;
use hmac::{Hmac, Mac};
use russh::keys::PublicKey;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Clone)]
struct Entry {
    marker: Option<String>,
    key: PublicKey,
}

enum Pat {
    Cidr(IpAddr, u8),
    Wild(String),
}

struct PatList {
    pos: Vec<Pat>,
    neg: Vec<Pat>,
}

enum HostPat {
    Plain(PatList),
    Hashed { salt: Vec<u8>, hash: Vec<u8> },
}

#[derive(Default)]
pub struct KnownHosts {
    exact: HashMap<String, Vec<Entry>>,
    patterns: Vec<(HostPat, Entry)>,
}

/// The keys known_hosts gives for one host.
#[derive(Default, Clone)]
pub struct Matched {
    pub trusted: Vec<PublicKey>,
    pub revoked: Vec<PublicKey>,
    pub ca: Vec<PublicKey>,
}

/// str.splitlines() separators.
pub fn py_splitlines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let b: Vec<(usize, char)> = s.char_indices().collect();
    let mut i = 0;
    while i < b.len() {
        let (pos, c) = b[i];
        let sep = matches!(
            c,
            '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}'
        );
        if sep {
            out.push(&s[start..pos]);
            let mut next = pos + c.len_utf8();
            if c == '\r' && i + 1 < b.len() && b[i + 1].1 == '\n' {
                next += 1;
                i += 1;
            }
            start = next;
        }
        i += 1;
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// str.split(None, maxsplit).
fn py_split_ws(s: &str, maxsplit: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s.trim_start_matches(crate::pyval::is_py_space);
    while !rest.is_empty() {
        if out.len() == maxsplit {
            out.push(rest);
            break;
        }
        let end = rest.find(crate::pyval::is_py_space).unwrap_or(rest.len());
        out.push(&rest[..end]);
        rest = rest[end..].trim_start_matches(crate::pyval::is_py_space);
    }
    out
}

/// ipaddress.ip_network(p) (strict): an address, or address/prefix with no host bits set.
fn ip_network(p: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = match p.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (p, None),
    };
    let ip: IpAddr = a.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = match l {
        None => max,
        Some(l) if !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()) && l.len() <= 3 => l.parse::<u8>().ok()?,
        _ => return None,
    };
    if len > max {
        return None;
    }
    if masked(&ip, len) != ip {
        return None;
    }
    Some((ip, len))
}

fn masked(ip: &IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
            IpAddr::V4((u32::from(*v) & m).into())
        }
        IpAddr::V6(v) => {
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
            IpAddr::V6((u128::from(*v) & m).into())
        }
    }
}

/// fnmatch with only `*` and `?` special (asyncssh escapes the brackets).
fn glob(pat: &[char], s: &[char]) -> bool {
    let (mut p, mut i, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while i < s.len() {
        if p < pat.len() && (pat[p] == '?' || pat[p] == s[i]) {
            p += 1;
            i += 1;
        } else if p < pat.len() && pat[p] == '*' {
            star = Some(p);
            mark = i;
            p += 1;
        } else if let Some(sp) = star {
            p = sp + 1;
            mark += 1;
            i = mark;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}

impl Pat {
    fn build(p: &str) -> Pat {
        match ip_network(p) {
            Some((ip, l)) => Pat::Cidr(ip, l),
            None => Pat::Wild(p.to_string()),
        }
    }
    fn matches(&self, host: &str, addr: &str, ip: Option<IpAddr>) -> bool {
        match self {
            Pat::Cidr(net, l) => match ip {
                Some(ip) => ip.is_ipv4() == net.is_ipv4() && masked(&ip, *l) == *net,
                None => false,
            },
            Pat::Wild(w) => {
                let wc: Vec<char> = w.chars().collect();
                (!host.is_empty() && glob(&wc, &host.chars().collect::<Vec<_>>()))
                    || (!addr.is_empty() && glob(&wc, &addr.chars().collect::<Vec<_>>()))
            }
        }
    }
}

impl PatList {
    fn new(patterns: &str) -> PatList {
        let (mut pos, mut neg) = (Vec::new(), Vec::new());
        for p in patterns.split(',') {
            match p.strip_prefix('!') {
                Some(n) => neg.push(Pat::build(n)),
                None => pos.push(Pat::build(p)),
            }
        }
        PatList { pos, neg }
    }
    fn matches(&self, host: &str, addr: &str, ip: Option<IpAddr>) -> bool {
        self.pos.iter().any(|p| p.matches(host, addr, ip))
            && !self.neg.iter().any(|p| p.matches(host, addr, ip))
    }
}

fn hmac_sha1(key: &[u8], v: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("hmac key");
    m.update(v);
    m.finalize().into_bytes().to_vec()
}

impl HostPat {
    fn matches(&self, host: &str, addr: &str, ip: Option<IpAddr>) -> bool {
        match self {
            HostPat::Plain(l) => l.matches(host, addr, ip),
            HostPat::Hashed { salt, hash } => {
                hmac_sha1(salt, host.as_bytes()) == *hash || hmac_sha1(salt, addr.as_bytes()) == *hash
            }
        }
    }
}

fn verr(msg: String) -> SshError {
    SshError::new("ValueError", msg)
}

impl KnownHosts {
    /// SSHKnownHosts.load(text).
    pub fn parse(text: &str) -> Result<KnownHosts, SshError> {
        let mut kh = KnownHosts::default();
        for line in py_splitlines(text) {
            let line = crate::pyval::py_strip(line);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (marker, pattern, data) = if let Some(rest) = line.strip_prefix('@') {
                let p = py_split_ws(rest, 2);
                if p.len() != 3 {
                    return Err(verr(format!("Invalid known hosts entry: {line}")));
                }
                (Some(p[0].to_string()), p[1], p[2])
            } else {
                let p = py_split_ws(line, 1);
                if p.len() != 2 {
                    return Err(verr(format!("Invalid known hosts entry: {line}")));
                }
                (None, p[0], p[1])
            };
            if let Some(m) = &marker {
                if m != "cert-authority" && m != "revoked" {
                    return Err(verr(format!("Invalid known hosts marker: {m}")));
                }
            }
            // Keys this build cannot parse (certificates, X.509, ed448...) are skipped, as
            // asyncssh skips the ones it cannot parse.
            let Ok(key) = PublicKey::from_openssh(data) else { continue };
            let entry = Entry { marker, key };
            if pattern.contains(['*', '?', '|', '/', '!']) {
                let hp = if pattern.starts_with('|') {
                    let parts: Vec<&str> = pattern[1..].split('|').collect();
                    if parts.len() != 3 {
                        return Err(verr(format!("Invalid known hosts hash entry: {pattern}")));
                    }
                    let salt = a2b_base64(parts[1].as_bytes())
                        .map_err(|_| verr(format!("Invalid known hosts hash entry: {pattern}")))?;
                    let hash = a2b_base64(parts[2].as_bytes())
                        .map_err(|_| verr(format!("Invalid known hosts hash entry: {pattern}")))?;
                    if parts[0] != "1" {
                        return Err(verr(format!("Invalid known hosts hash type: {}", parts[0])));
                    }
                    HostPat::Hashed { salt, hash }
                } else {
                    HostPat::Plain(PatList::new(pattern))
                };
                kh.patterns.push((hp, entry));
            } else {
                for h in pattern.split(',') {
                    kh.exact.entry(h.to_string()).or_default().push(entry.clone());
                }
            }
        }
        Ok(kh)
    }

    fn match_once(&self, host: &str, addr: &str, port: Option<u16>) -> Matched {
        let ip: Option<IpAddr> = if !addr.is_empty() {
            addr.parse().ok()
        } else {
            host.parse().ok()
        };
        let (h, a) = match port {
            Some(p) => (
                if host.is_empty() { String::new() } else { format!("[{host}]:{p}") },
                if addr.is_empty() { String::new() } else { format!("[{addr}]:{p}") },
            ),
            None => (host.to_string(), addr.to_string()),
        };
        let mut entries: Vec<&Entry> = Vec::new();
        entries.extend(self.exact.get(&h).into_iter().flatten());
        entries.extend(self.exact.get(&a).into_iter().flatten());
        entries.extend(
            self.patterns
                .iter()
                .filter(|(p, _)| p.matches(&h, &a, ip))
                .map(|(_, e)| e),
        );
        let mut m = Matched::default();
        for e in entries {
            match e.marker.as_deref() {
                Some("revoked") => m.revoked.push(e.key.clone()),
                Some(_) => m.ca.push(e.key.clone()),
                None => m.trusted.push(e.key.clone()),
            }
        }
        m
    }

    /// SSHKnownHosts.match(host, addr, port): port None for 22; a port-qualified lookup that
    /// finds nothing is retried without the port.
    pub fn lookup(&self, host: &str, addr: &str, port: u16) -> Matched {
        let port = (port != 22).then_some(port);
        let m = self.match_once(host, addr, port);
        if port.is_some() && m.trusted.is_empty() && m.ca.is_empty() {
            return self.match_once(host, addr, None);
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn k() -> String {
        russh::keys::PrivateKey::random(&mut rand::rngs::OsRng, russh::keys::Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap()
    }

    fn keys(kh: &KnownHosts, host: &str, addr: &str, port: u16) -> usize {
        kh.lookup(host, addr, port).trusted.len()
    }

    #[test]
    fn matching_rules() {
        let (k1, k2) = (k(), k());
        #[allow(non_snake_case)]
        let (K1, K2) = (k1.as_str(), k2.as_str());
        let salt = [7u8; 20];
        let h = hmac_sha1(&salt, b"[box]:2222");
        let b64 = |b: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b);
        let text = format!(
            "# c\n\n[box]:2222 {K1}\nplain {K1}\n|1|{}|{} {K1}\n[web-*]:2222,!web-bad* {K1}\n10.0.0.0/8 {K1}\n@revoked rv {K2}\nbad-key ssh-ed25519 AAAA\n",
            b64(&salt),
            b64(&h)
        );
        let kh = KnownHosts::parse(&text).unwrap();
        assert_eq!(keys(&kh, "box", "", 2222), 2); // exact + hashed
        assert_eq!(keys(&kh, "plain", "", 2222), 1); // retried without the port
        assert_eq!(keys(&kh, "plain", "", 22), 1);
        assert_eq!(keys(&kh, "web-1", "", 2222), 1);
        // asyncssh 2.24 answers 1 here: "!web-bad*" is matched against "[web-bad1]:2222".
        assert_eq!(keys(&kh, "web-bad1", "", 2222), 1);
        assert_eq!(keys(&kh, "x", "10.1.2.3", 22), 1); // CIDR on the peer address
        assert_eq!(keys(&kh, "x", "11.1.2.3", 22), 0);
        assert_eq!(kh.lookup("rv", "", 22).revoked.len(), 1);
        for (bad, msg) in [
            ("justoneword\n", "Invalid known hosts entry: justoneword"),
            (&format!("@foo h {K1}\n") as &str, "Invalid known hosts marker: foo"),
            (&format!("|2|AAAA|AAAA {K1}\n"), "Invalid known hosts hash type: 2"),
            (&format!("|1|AAAA {K1}\n"), "Invalid known hosts hash entry: |1|AAAA"),
        ] {
            assert_eq!(KnownHosts::parse(bad).err().unwrap().msg, msg);
        }
    }
}
