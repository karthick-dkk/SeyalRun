//! Port of `core/libs/apiscopes/__init__.py`. Pure tables and matchers; no regex crate needed.
#![forbid(unsafe_code)]

pub const LEGACY_SCOPES: [&str; 2] = ["read", "write"];

/// The ONLY scopes an admin may put on an agent/PAT.
pub const AGENT_GRANTABLE: [&str; 13] = [
    "inventory:read",
    "automation:read",
    "sessions:read",
    "audit:read",
    "metrics:read",
    "notifications:read",
    "automation:run",
    "inventory:write",
    "sessions:open",
    "notifications:ack",
    "posture:read",
    "patch:approve",
    "policy:write",
];

/// (label, kind) catalog for the issuance UI, in display order, keyed by scope.
pub const SCOPE_CATALOG: [(&str, &str, &str); 13] = [
    ("inventory:read", "Read inventory", "read"),
    ("automation:read", "Read automation", "read"),
    ("sessions:read", "Read session history", "read"),
    ("audit:read", "Read audit log", "read"),
    ("metrics:read", "Read metrics", "read"),
    ("notifications:read", "Read notifications", "read"),
    ("automation:run", "Run allowlisted automation", "action"),
    (
        "inventory:write",
        "Manage inventory (hosts/zones/groups)",
        "action",
    ),
    ("sessions:open", "Open SSH/SFTP sessions", "action"),
    ("notifications:ack", "Acknowledge notifications", "action"),
    (
        "posture:read",
        "Read posture (host facts, feeds, findings)",
        "read",
    ),
    ("patch:approve", "Approve patch deployments", "action"),
    ("policy:write", "Manage posture policies", "action"),
];

/// segment -> (read_scope, write_scope)
const SEGMENT_SCOPES: [(&str, &str, &str); 33] = [
    ("hosts", "inventory:read", "inventory:write"),
    ("host-groups", "inventory:read", "inventory:write"),
    ("zones", "inventory:read", "inventory:write"),
    ("credential-templates", "inventory:read", "inventory:write"),
    ("credentials", "credentials:read", "credentials:write"),
    ("projects", "automation:read", "automation:write"),
    ("job-templates", "automation:read", "automation:write"),
    ("schedules", "automation:read", "automation:write"),
    ("job-runs", "automation:read", "automation:write"),
    (
        "secret-management-jobs",
        "automation:read",
        "automation:write",
    ),
    ("housekeeping", "automation:read", "automation:write"),
    ("test-connection", "automation:read", "automation:write"),
    ("ssh", "sessions:open", "sessions:open"),
    ("sftp", "sessions:open", "sessions:open"),
    ("recordings", "sessions:read", "admin:write"),
    ("audit", "audit:read", "admin:write"),
    ("metrics", "metrics:read", "admin:write"),
    ("notifications", "notifications:read", "notifications:ack"),
    ("triggers", "automation:read", "admin:write"),
    ("trigger-bindings", "admin:read", "admin:write"),
    ("users", "admin:read", "admin:write"),
    ("roles", "admin:read", "admin:write"),
    ("authorizations", "admin:read", "admin:write"),
    ("access-reviews", "admin:read", "admin:write"),
    ("command-groups", "admin:read", "admin:write"),
    ("command-filters", "admin:read", "admin:write"),
    ("login-acls", "admin:read", "admin:write"),
    ("api-tokens", "admin:read", "admin:write"),
    ("settings", "admin:read", "admin:write"),
    ("integrations", "admin:read", "admin:write"),
    ("log-backend", "admin:read", "admin:write"),
    ("posture", "posture:read", "admin:write"),
    ("changes", "posture:read", "admin:write"),
];

fn is_read(method: &str) -> bool {
    let m = method.to_uppercase();
    m == "GET" || m == "HEAD"
}

/// `[A-Za-z0-9_-]+` fullmatch.
fn is_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_run_pseudo_segment(segment: &str, method: &str, path: &str) -> bool {
    segment == "job-templates" && method == "POST" && path.trim_end_matches('/').ends_with("/run")
}

fn posture_scope(method: &str, path: &str) -> Option<&'static str> {
    if is_read(method) {
        return None;
    }
    let p = path.trim_matches('/');
    // posture/patches/<id>/approve
    if let Some(rest) = p.strip_prefix("posture/patches/") {
        if let Some(id) = rest.strip_suffix("/approve") {
            if is_id(id) {
                return Some("patch:approve");
            }
        }
    }
    // posture/policies(/<id>)*
    if let Some(rest) = p.strip_prefix("posture/policies") {
        if rest.is_empty() {
            return Some("policy:write");
        }
        if let Some(segs) = rest.strip_prefix('/') {
            if segs.split('/').all(is_id) {
                return Some("policy:write");
            }
        }
    }
    None
}

/// The single scope a PAT must hold to call `(segment, method)`; `None` = deny by default.
pub fn required_scope(segment: &str, method: &str, path: &str) -> Option<&'static str> {
    if is_run_pseudo_segment(segment, method, path) {
        return Some("automation:run");
    }
    if segment == "posture" {
        if let Some(s) = posture_scope(method, path) {
            return Some(s);
        }
    }
    let (_, r, w) = SEGMENT_SCOPES.iter().find(|(s, _, _)| *s == segment)?;
    Some(if is_read(method) { r } else { w })
}

pub fn scope_allows(scopes: &[String], segment: &str, method: &str, path: &str) -> bool {
    let has = |s: &str| scopes.iter().any(|x| x == s);
    let read = is_read(method);
    if read && has("read") {
        return true;
    }
    if !read && has("write") {
        return true;
    }
    required_scope(segment, method, path).is_some_and(has)
}

/// The scopes a new token may not hold, in input order (duplicates kept).
pub fn validate_agent_scopes(scopes: &[String]) -> Vec<String> {
    scopes
        .iter()
        .filter(|s| !AGENT_GRANTABLE.contains(&s.as_str()))
        .cloned()
        .collect()
}

pub fn has_legacy_scopes(scopes: Option<&[String]>) -> bool {
    scopes
        .unwrap_or(&[])
        .iter()
        .any(|s| LEGACY_SCOPES.contains(&s.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn segments_and_methods() {
        assert_eq!(
            required_scope("hosts", "get", "hosts"),
            Some("inventory:read")
        );
        assert_eq!(
            required_scope("hosts", "DELETE", "hosts/1"),
            Some("inventory:write")
        );
        assert_eq!(
            required_scope("credentials", "GET", "credentials"),
            Some("credentials:read")
        );
        assert_eq!(required_scope("nope", "GET", "nope"), None);
        assert_eq!(required_scope("", "GET", ""), None);
        assert_eq!(required_scope("ssh", "POST", "ssh"), Some("sessions:open"));
    }

    #[test]
    fn run_pseudo_segment_is_case_sensitive_post() {
        assert_eq!(
            required_scope("job-templates", "POST", "job-templates/x/run/"),
            Some("automation:run")
        );
        assert_eq!(
            required_scope("job-templates", "post", "job-templates/x/run"),
            Some("automation:write")
        );
        assert_eq!(
            required_scope("job-templates", "POST", "job-templates/x"),
            Some("automation:write")
        );
    }

    #[test]
    fn posture_paths() {
        assert_eq!(
            required_scope("posture", "POST", "posture/patches/p-1/approve"),
            Some("patch:approve")
        );
        assert_eq!(
            required_scope("posture", "PUT", "/posture/policies/a/b/"),
            Some("policy:write")
        );
        assert_eq!(
            required_scope("posture", "POST", "posture/policies"),
            Some("policy:write")
        );
        assert_eq!(
            required_scope("posture", "POST", "posture/policies/../feeds/import"),
            Some("admin:write")
        );
        assert_eq!(
            required_scope("posture", "POST", "posture/policies//x"),
            Some("admin:write")
        );
        assert_eq!(
            required_scope("posture", "POST", "posture/policiesx"),
            Some("admin:write")
        );
        assert_eq!(
            required_scope("posture", "GET", "posture/policies"),
            Some("posture:read")
        );
    }

    #[test]
    fn allows_and_validate() {
        assert!(scope_allows(&v(&["read"]), "users", "GET", "users"));
        assert!(!scope_allows(&v(&["read"]), "users", "POST", "users"));
        assert!(scope_allows(&v(&["write"]), "users", "post", "users"));
        assert!(!scope_allows(
            &v(&["inventory:read"]),
            "mystery",
            "GET",
            "x"
        ));
        assert_eq!(
            validate_agent_scopes(&v(&["read", "audit:read", "credentials:read", "read"])),
            v(&["read", "credentials:read", "read"])
        );
        assert!(has_legacy_scopes(Some(&v(&["write"]))));
        assert!(!has_legacy_scopes(None));
    }
}
