//! Small Python-library equivalents the routes need (shlex.quote, urllib.parse.urlparse).

/// Runs of these are never replayed by the generic re-run button (app/_host_ops.py NO_RERUN_ACTIONS).
pub const NO_RERUN_ACTIONS: [&str; 4] = ["package_ops", "host_reboot", "server_policy", "benchmark_scan"];

/// `shlex.quote`.
pub fn shlex_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    let safe = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'));
    if safe {
        return s.into();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// What `urllib.parse.urlparse(url)` yields that the playbook import looks at.
pub struct Parsed {
    pub scheme: String,
    pub hostname: Option<String>,
    pub path: String,
}

pub fn urlparse(url: &str) -> Parsed {
    // urlsplit: strip leading C0 control/space characters, then drop \t \r \n anywhere.
    let url: String = url
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let mut rest = url.as_str();
    let mut scheme = String::new();
    if let Some(i) = rest.find(':') {
        let cand = &rest[..i];
        let mut ch = cand.chars();
        let ok = ch.next().is_some_and(|c| c.is_ascii_alphabetic())
            && cand.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if ok {
            scheme = cand.to_ascii_lowercase();
            rest = &rest[i + 1..];
        }
    }
    let mut netloc = "";
    if let Some(r) = rest.strip_prefix("//") {
        let end = r.find(['/', '?', '#']).unwrap_or(r.len());
        netloc = &r[..end];
        rest = &r[end..];
    }
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let path = rest[..path_end].to_string();
    // .hostname
    let hostinfo = netloc.rsplit_once('@').map(|(_, h)| h).unwrap_or(netloc);
    let hostname = if let Some(stripped) = hostinfo.strip_prefix('[') {
        stripped.split_once(']').map(|(h, _)| h.to_ascii_lowercase())
    } else {
        Some(
            hostinfo
                .split_once(':')
                .map(|(h, _)| h)
                .unwrap_or(hostinfo)
                .to_ascii_lowercase(),
        )
    }
    .filter(|h| !h.is_empty());
    Parsed {
        scheme,
        hostname,
        path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quote_matches_shlex() {
        assert_eq!(shlex_quote(""), "''");
        assert_eq!(shlex_quote("a b"), "'a b'");
        assert_eq!(shlex_quote("it's"), "'it'\"'\"'s'");
        assert_eq!(shlex_quote("a/b-c.d"), "a/b-c.d");
        assert_eq!(shlex_quote("é"), "'é'");
    }
    #[test]
    fn urlparse_hostname() {
        let p = urlparse("https://User@GitHub.com:443/a/b");
        assert_eq!((p.scheme.as_str(), p.hostname.as_deref(), p.path.as_str()), ("https", Some("github.com"), "/a/b"));
        assert_eq!(urlparse("https://evil.com\\@github.com/x").hostname.as_deref(), Some("github.com"));
    }
}

// app/_host_ops.py parameter names / op sets the routes and the sweeps look at.
pub const PACKAGE_ACTION: &str = "package_ops";
pub const REBOOT_ACTION: &str = "host_reboot";
pub const POLICY_ACTION: &str = "server_policy";
pub const HOST_OP_PARAM: &str = "_host_op";
pub const OP_TOKEN_PARAM: &str = "_op_token";
pub const HOOK_TEMPLATE_PARAM: &str = "_hook_template_updated_at";
pub const APPROVED_BY_PARAM: &str = "_approved_by";
pub const READ_ONLY_OPS: [&str; 4] = ["plan", "snapshot", "policy_check", "cis_scan"];
