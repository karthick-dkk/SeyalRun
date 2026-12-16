//! Wrapper over rust/crates/sr-rbaccore (bridge stub signatures).
#![forbid(unsafe_code)]

use serde_json::Value;
use sr_rbaccore as rc;

pub fn merge_roles(direct: Vec<String>, group_roles: Vec<String>) -> Result<Vec<String>, String> {
    Ok(rc::merge_roles(&direct, &group_roles))
}

pub fn primary_role(roles: Vec<String>) -> Result<String, String> {
    Ok(rc::primary_role(&roles))
}

pub fn role_allows(doc: Option<Value>, method: String, seg: String) -> Result<bool, String> {
    rc::role_allows(&doc.unwrap_or(Value::Null), &method, &seg)
}

pub fn doc_can_reveal(doc: Option<Value>) -> Result<bool, String> {
    rc::doc_can_reveal(&doc.unwrap_or(Value::Null))
}

pub fn doc_can_mfa(doc: Option<Value>) -> Result<bool, String> {
    rc::doc_can_mfa(&doc.unwrap_or(Value::Null))
}

pub fn bypasses_authz(roles: Vec<String>) -> Result<bool, String> {
    Ok(rc::bypasses_authz(&roles))
}

pub fn authz_bypass_role_names() -> Result<Value, String> {
    let mut names = rc::authz_bypass_role_names();
    names.sort_unstable();
    Ok(serde_json::json!({ "$set": names }))
}

pub fn role_rank(name: String, doc: Option<Value>) -> Result<i64, String> {
    Ok(rc::role_rank(&name, &doc.unwrap_or(Value::Null)))
}

pub fn highest_rank(ranks: Vec<i64>) -> Result<i64, String> {
    Ok(rc::highest_rank(&ranks))
}

pub fn outranks(actor_rank: i64, actor_is_superadmin: bool, other_rank: i64) -> Result<bool, String> {
    Ok(rc::outranks(actor_rank, actor_is_superadmin, other_rank))
}

pub fn doc_within(doc: Option<Value>, holder_docs: Value) -> Result<bool, String> {
    // anything but a list holds nothing (Python: `isinstance(holder_docs, list)`)
    let holders = match holder_docs {
        Value::Array(a) => a,
        _ => vec![],
    };
    Ok(rc::doc_within(&doc.unwrap_or(Value::Null), &holders))
}
