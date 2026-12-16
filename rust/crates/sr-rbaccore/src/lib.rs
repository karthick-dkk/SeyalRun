//! Port of `core/libs/rbaccore/__init__.py`: built-in role permission docs and the pure
//! merge/check helpers. Permission docs are JSON values (`{"all": bool, "flags": [...], "perms": {...}}`),
//! so the checks keep Python's truthiness and `in` semantics for them.
#![forbid(unsafe_code)]

use serde_json::{json, Map, Value};

pub const ALL_METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
/// Highest privilege first.
pub const PRECEDENCE: [&str; 4] = ["superadmin", "admin", "support", "user"];
const AUTHZ_BYPASS: [&str; 2] = ["superadmin", "admin"];

const INVENTORY: &[&str] = &[
    "hosts",
    "host-groups",
    "credentials",
    "credential-templates",
];
const ZONES: &[&str] = &["zones"];
const AUTOMATION: &[&str] = &[
    "projects",
    "job-templates",
    "schedules",
    "job-runs",
    "secret-management-jobs",
    "trigger-bindings",
    "triggers",
];
const SELF: &[&str] = &[
    "ssh",
    "sftp",
    "recordings",
    "metrics",
    "api-tokens",
    "notifications",
];
const POSTURE: &[&str] = &["posture"];
const CHANGES: &[&str] = &["changes"];

fn methods(m: &[&str]) -> Value {
    json!(m)
}

fn grant(perms: &mut Map<String, Value>, segs: &[&[&str]]) {
    for seg in segs.iter().flat_map(|g| g.iter()) {
        perms.insert((*seg).to_string(), methods(&ALL_METHODS));
    }
}

/// `BUILTIN_ROLE_PERMS`, key order as in Python.
pub fn builtin_role_perms() -> Value {
    let mut admin = Map::new();
    grant(
        &mut admin,
        &[INVENTORY, ZONES, AUTOMATION, SELF, POSTURE, CHANGES],
    );
    admin.insert("authorizations".into(), methods(&ALL_METHODS));
    admin.insert("access-reviews".into(), methods(&ALL_METHODS));
    admin.insert("audit".into(), methods(&["GET"]));
    admin.insert("users".into(), methods(&["GET", "PUT"]));
    admin.insert("roles".into(), methods(&["GET"]));

    let mut support = Map::new();
    grant(&mut support, &[INVENTORY, AUTOMATION]);
    for (k, v) in [
        ("authorizations", methods(&ALL_METHODS)),
        ("ssh", methods(&["GET", "POST", "DELETE"])),
        ("sftp", methods(&ALL_METHODS)),
        ("recordings", methods(&["GET"])),
        ("metrics", methods(&["GET"])),
        ("posture", methods(&["GET"])),
        ("changes", methods(&ALL_METHODS)),
        ("api-tokens", methods(&ALL_METHODS)),
        ("notifications", methods(&["GET"])),
        ("users", methods(&["GET", "PUT"])),
        ("roles", methods(&["GET"])),
    ] {
        support.insert(k.into(), v);
    }

    json!({
        "superadmin": {"all": true, "flags": ["reveal"], "perms": {}},
        "admin": {"flags": ["reveal", "mfa"], "perms": admin},
        "support": {"flags": [], "perms": support},
        "user": {"flags": [], "perms": {
            "hosts": ["GET"],
            "ssh": ["GET", "POST", "DELETE"],
            "sftp": ALL_METHODS,
            "job-runs": ["GET"],
            "job-templates": ["GET"],
            "api-tokens": ALL_METHODS,
            "notifications": ["GET"],
            "playbook-run": ["POST"],
            "changes": ["GET"],
            "recordings": ["GET"],
        }},
    })
}

/// The built-in role names, in `BUILTIN_ROLE_PERMS` order.
pub fn builtin_role_names() -> Vec<&'static str> {
    PRECEDENCE.to_vec()
}

/// Effective role set = direct union group-granted, deduped, ordered by precedence
/// (unknown roles appended in first-seen order). Empty names are dropped.
pub fn merge_roles<A: AsRef<str>, B: AsRef<str>>(direct: &[A], group_roles: &[B]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for r in direct
        .iter()
        .map(AsRef::as_ref)
        .chain(group_roles.iter().map(AsRef::as_ref))
    {
        if !r.is_empty() && !seen.iter().any(|s| s == r) {
            seen.push(r.to_string());
        }
    }
    let mut out: Vec<String> = PRECEDENCE
        .iter()
        .filter(|p| seen.iter().any(|s| s == *p))
        .map(|p| p.to_string())
        .collect();
    out.extend(
        seen.into_iter()
            .filter(|r| !PRECEDENCE.contains(&r.as_str())),
    );
    out
}

pub fn primary_role<S: AsRef<str>>(roles: &[S]) -> String {
    for p in PRECEDENCE {
        if roles.iter().any(|r| r.as_ref() == p) {
            return p.to_string();
        }
    }
    roles
        .first()
        .map_or_else(|| "user".to_string(), |r| r.as_ref().to_string())
}

/// Where ONE role sits in `PRECEDENCE`: 0 = superadmin ... len-1 = user (lower = more
/// privilege). A built-in role ranks by its name. A custom role ranks as 'user', unless its
/// stored permission document is all-access ("all" truthy): then it ranks as superadmin.
pub fn role_rank(name: &str, doc: &Value) -> i64 {
    if let Some(i) = PRECEDENCE.iter().position(|p| *p == name) {
        return i as i64;
    }
    if doc.as_object().and_then(|o| o.get("all")).is_some_and(truthy) {
        return 0;
    }
    LOWEST_RANK
}

/// The rank of 'user', the lowest built-in role.
pub const LOWEST_RANK: i64 = PRECEDENCE.len() as i64 - 1;

/// The rank of an account (or a group) from the ranks of its roles: the most privileged one.
/// No role at all ranks as 'user'.
pub fn highest_rank(ranks: &[i64]) -> i64 {
    ranks.iter().copied().fold(LOWEST_RANK, i64::min)
}

/// May the actor grant a role of rank `other_rank`, or change an account or group whose highest
/// role has that rank? Only what is strictly BELOW the actor's own highest role; a real
/// superadmin (the built-in role, not a custom all-access one) keeps full rights.
pub fn outranks(actor_rank: i64, actor_is_superadmin: bool, other_rank: i64) -> bool {
    actor_is_superadmin || other_rank > actor_rank
}

/// Python truthiness of a JSON value.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_none_or(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn py_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// Python `needle in container` for a str needle and a JSON container.
fn py_in(needle: &str, container: &Value) -> Result<bool, String> {
    match container {
        Value::Array(a) => Ok(a.iter().any(|x| x.as_str() == Some(needle))),
        Value::String(s) => Ok(s.contains(needle)),
        Value::Object(o) => Ok(o.contains_key(needle)),
        other => Err(format!(
            "TypeError: argument of type '{}' is not iterable",
            py_type(other)
        )),
    }
}

/// `doc.get(key)` on something that must be a dict.
fn get<'a>(doc: &'a Value, key: &str) -> Result<Option<&'a Value>, String> {
    match doc {
        Value::Object(o) => Ok(o.get(key)),
        other => Err(format!(
            "AttributeError: '{}' object has no attribute 'get'",
            py_type(other)
        )),
    }
}

/// `x or default`, as a reference.
fn or_else<'a>(v: Option<&'a Value>, default: &'a Value) -> &'a Value {
    match v {
        Some(v) if truthy(v) => v,
        _ => default,
    }
}

/// Does ONE role's permission doc permit `method` on segment `seg`?
pub fn role_allows(doc: &Value, method: &str, seg: &str) -> Result<bool, String> {
    if !truthy(doc) {
        return Ok(false);
    }
    if get(doc, "all")?.is_some_and(truthy) {
        return Ok(true);
    }
    let empty = json!({});
    let perms = or_else(get(doc, "perms")?, &empty);
    let m = match get(perms, seg)? {
        Some(v) if truthy(v) => Some(v),
        _ => get(perms, "*")?,
    };
    let Some(m) = m.filter(|v| truthy(v)) else {
        return Ok(false);
    };
    Ok(py_in(method, m)? || py_in("*", m)?)
}

fn doc_has_flag(doc: &Value, flag: &str) -> Result<bool, String> {
    if !truthy(doc) {
        return Ok(false);
    }
    if get(doc, "all")?.is_some_and(truthy) {
        return Ok(true);
    }
    let empty = json!([]);
    py_in(flag, or_else(get(doc, "flags")?, &empty))
}

pub fn doc_can_reveal(doc: &Value) -> Result<bool, String> {
    doc_has_flag(doc, "reveal")
}

pub fn doc_can_mfa(doc: &Value) -> Result<bool, String> {
    doc_has_flag(doc, "mfa")
}

/// True if the caller skips the mandatory resource-authorization gate (superadmin/admin only).
pub fn bypasses_authz<S: AsRef<str>>(roles: &[S]) -> bool {
    roles.iter().any(|r| AUTHZ_BYPASS.contains(&r.as_ref()))
}

pub fn authz_bypass_role_names() -> Vec<&'static str> {
    AUTHZ_BYPASS.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perms_table_equals_python() {
        let py: Value =
            serde_json::from_str(include_str!("../tests/builtin_role_perms.json")).unwrap();
        let ours = builtin_role_perms();
        assert_eq!(ours, py);
        // key order too (Python dict order)
        assert_eq!(
            serde_json::to_string(&ours).unwrap(),
            serde_json::to_string(&py).unwrap()
        );
    }

    #[test]
    fn merge_and_primary() {
        assert_eq!(
            merge_roles(&["user", "x"], &["admin", "user", "", "y"]),
            ["admin", "user", "x", "y"]
        );
        assert_eq!(merge_roles::<&str, &str>(&[], &[]), Vec::<String>::new());
        assert_eq!(primary_role(&["x", "support", "admin"]), "admin");
        assert_eq!(primary_role(&["zz", "yy"]), "zz");
        assert_eq!(primary_role::<&str>(&[]), "user");
    }

    #[test]
    fn allows() {
        let all = builtin_role_perms();
        assert_eq!(role_allows(&all["superadmin"], "DELETE", "x"), Ok(true));
        assert_eq!(role_allows(&all["user"], "GET", "hosts"), Ok(true));
        assert_eq!(role_allows(&all["user"], "POST", "hosts"), Ok(false));
        assert_eq!(role_allows(&all["user"], "GET", "nope"), Ok(false));
        assert_eq!(role_allows(&Value::Null, "GET", "hosts"), Ok(false));
        assert_eq!(
            role_allows(&json!({"perms": {"*": ["*"]}}), "PUT", "q"),
            Ok(true)
        );
        assert_eq!(
            role_allows(&json!({"perms": {"a": []}}), "GET", "a"),
            Ok(false)
        );
        assert_eq!(
            role_allows(&json!({"perms": {"a": [], "*": ["GET"]}}), "GET", "a"),
            Ok(true)
        );
        assert!(role_allows(&json!([1]), "GET", "a").is_err());
    }

    #[test]
    fn rank_and_outranks() {
        assert_eq!(role_rank("superadmin", &Value::Null), 0);
        assert_eq!(role_rank("admin", &json!({"all": true})), 1);
        assert_eq!(role_rank("support", &Value::Null), 2);
        assert_eq!(role_rank("user", &Value::Null), 3);
        assert_eq!(role_rank("auditor", &json!({"perms": {"users": ["PUT"]}})), 3);
        assert_eq!(role_rank("root2", &json!({"all": true})), 0);
        assert_eq!(role_rank("root2", &json!({"all": 0})), 3);
        assert_eq!(role_rank("x", &json!(["all"])), 3);
        assert_eq!(role_rank("Admin", &Value::Null), 3);
        assert_eq!(highest_rank(&[]), 3);
        assert_eq!(highest_rank(&[3, 1, 2]), 1);
        // strictly below only
        assert!(outranks(1, false, 2));
        assert!(!outranks(1, false, 1));
        assert!(!outranks(2, false, 1));
        assert!(!outranks(3, false, 3));
        // a custom all-access holder ranks 0 but is not exempt; the built-in superadmin is
        assert!(!outranks(0, false, 0));
        assert!(outranks(0, true, 0));
    }

    #[test]
    fn flags_and_bypass() {
        let all = builtin_role_perms();
        assert_eq!(doc_can_reveal(&all["admin"]), Ok(true));
        assert_eq!(doc_can_reveal(&all["support"]), Ok(false));
        assert_eq!(doc_can_mfa(&all["admin"]), Ok(true));
        assert_eq!(doc_can_mfa(&all["superadmin"]), Ok(true));
        assert_eq!(doc_can_mfa(&all["user"]), Ok(false));
        assert_eq!(doc_can_reveal(&Value::Null), Ok(false));
        assert!(bypasses_authz(&["user", "admin"]));
        assert!(!bypasses_authz(&["support", "user"]));
        assert!(!bypasses_authz::<&str>(&[]));
    }
}
