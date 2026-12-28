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

const WRITE_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];
const ADMIN_RANK: i64 = 1;
const SUPPORT_RANK: i64 = 2;

/// `needle in container` as the checks below apply it to a stored document (a list holds it,
/// a str contains it, a dict has the key); anything else holds nothing.
fn has(container: Option<&Value>, needle: &str) -> bool {
    container.is_some_and(|c| py_in(needle, c).unwrap_or(false))
}

/// `role_allows` that answers false for a document it cannot read.
fn allows(doc: &Value, method: &str, seg: &str) -> bool {
    role_allows(doc, method, seg).unwrap_or(false)
}

/// Where ONE role sits in `PRECEDENCE`: 0 = superadmin ... len-1 = user (lower = more
/// privilege). A built-in role ranks by its name. A custom role ranks by what its stored
/// permission document GRANTS, never by its name: superadmin when it is all-access ("all"
/// truthy) or carries the "*" wildcard segment; admin when it carries the reveal or mfa flag,
/// or a write the built-in support role does not have; support when it has a write the
/// built-in user role does not have; user otherwise. Total: a document the gateway could not
/// read grants nothing.
pub fn role_rank(name: &str, doc: &Value) -> i64 {
    if let Some(i) = PRECEDENCE.iter().position(|p| *p == name) {
        return i as i64;
    }
    let Some(doc) = doc.as_object() else {
        return LOWEST_RANK;
    };
    let perms = doc.get("perms").and_then(Value::as_object);
    if doc.get("all").is_some_and(truthy) || perms.and_then(|p| p.get("*")).is_some_and(truthy) {
        return 0;
    }
    let flags = doc.get("flags");
    if has(flags, "reveal") || has(flags, "mfa") {
        return ADMIN_RANK;
    }
    let builtin = builtin_role_perms();
    let (user, support) = (&builtin["user"], &builtin["support"]);
    let mut rank = LOWEST_RANK;
    for (seg, methods) in perms.into_iter().flatten() {
        let any = has(Some(methods), "*");
        for m in WRITE_METHODS.iter().filter(|m| any || has(Some(methods), m)) {
            if allows(user, m, seg) {
                continue;
            }
            if !allows(support, m, seg) {
                return ADMIN_RANK;
            }
            rank = SUPPORT_RANK;
        }
    }
    rank
}

/// Does every capability `doc` grants exist in at least one of `holder_docs` (the documents of
/// the roles somebody holds)? all-access needs an all-access holder; the "*" segment needs a
/// holder with that wildcard; each method of each segment and each flag needs a holder that
/// has it. Total.
pub fn doc_within(doc: &Value, holder_docs: &[Value]) -> bool {
    let Some(doc) = doc.as_object() else {
        return true;
    };
    let holders: Vec<&Value> = holder_docs.iter().filter(|h| h.is_object()).collect();
    if holders.iter().any(|h| h.get("all").is_some_and(truthy)) {
        return true;
    }
    if doc.get("all").is_some_and(truthy) {
        return false;
    }
    let flags = doc.get("flags");
    let mut wanted: Vec<&str> = match flags {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    wanted.extend(["reveal", "mfa"].into_iter().filter(|f| has(flags, f)));
    if wanted.iter().any(|flag| !holders.iter().any(|h| has(h.get("flags"), flag))) {
        return false;
    }
    for (seg, methods) in doc.get("perms").and_then(Value::as_object).into_iter().flatten() {
        let mut wanted: Vec<&str> = match methods {
            Value::Array(a) => a.iter().filter_map(Value::as_str).filter(|m| *m != "*").collect(),
            _ => vec![],
        };
        let any = has(Some(methods), "*");
        wanted.extend(ALL_METHODS.into_iter().filter(|m| any || has(Some(methods), m)));
        if wanted.iter().any(|m| !holders.iter().any(|h| allows(h, m, seg))) {
            return false;
        }
    }
    true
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
        // custom roles rank by what they grant, never by their name
        assert_eq!(role_rank("auditor", &json!({"perms": {"users": ["PUT"]}})), 2);
        assert_eq!(role_rank("auditor", &json!({"perms": {"users": ["POST"]}})), 1);
        assert_eq!(role_rank("auditor", &json!({"perms": {"audit": ["GET"], "ssh": ["POST"], "playbook-run": ["POST"]}})), 3);
        assert_eq!(role_rank("x", &json!({"perms": {"*": ["GET"]}})), 0);
        assert_eq!(role_rank("x", &json!({"flags": ["mfa"]})), 1);
        assert_eq!(role_rank("x", &json!({"flags": "reveal"})), 1);
        assert_eq!(role_rank("x", &json!({"perms": {"settings": ["*"]}})), 1);
        assert_eq!(role_rank("x", &json!({"perms": {"hosts": "GET,POST"}})), 2);
        assert_eq!(role_rank("x", &json!({"perms": {"hosts": 5}})), 3);
        assert_eq!(role_rank("x", &json!({"perms": [1]})), 3);
        let all = builtin_role_perms();
        for (i, name) in PRECEDENCE.iter().enumerate() {
            assert_eq!(role_rank("copy", &all[*name]), i as i64, "{name}");
        }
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
    fn within() {
        let all = builtin_role_perms();
        let (sup, adm) = (all["support"].clone(), all["admin"].clone());
        let w = |d: Value, h: &[Value]| doc_within(&d, h);
        assert!(w(json!({"perms": {"hosts": ["GET", "POST"]}}), &[sup.clone()]));
        assert!(!w(json!({"perms": {"users": ["POST"]}}), &[sup.clone()]));
        assert!(!w(json!({"flags": ["reveal"]}), &[sup.clone()]));
        assert!(w(json!({"flags": ["reveal", "mfa"]}), &[adm.clone()]));
        assert!(!w(json!({"flags": ["future"]}), &[adm.clone()]));
        assert!(!w(json!({"all": 1}), &[adm.clone()]));
        assert!(w(json!({"all": 1}), &[json!({"all": true})]));
        assert!(!w(json!({"perms": {"*": ["GET"]}}), &[adm]));
        assert!(w(json!({"perms": {"*": ["GET"]}}), &[json!({"perms": {"*": ["*"]}})]));
        assert!(w(Value::Null, &[]) && w(json!({}), &[]) && w(json!({"perms": {"a": []}}), &[]));
        assert!(!w(json!({"perms": {"a": ["GET"]}}), &[]));
        assert!(!w(json!({"perms": {"hosts": ["*"]}}), &[json!({"perms": {"hosts": ["GET"]}})]));
        assert!(w(json!({"perms": {"hosts": ["*"]}}), &[sup.clone()]));
        assert!(!w(json!({"perms": {"hosts": ["OPTIONS"]}}), &[sup]));
        assert!(w(json!({"perms": {"hosts": ["OPTIONS"]}}), &[json!({"perms": {"hosts": ["*"]}})]));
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
