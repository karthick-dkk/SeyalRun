//! Small pieces every route module shares.

use crate::audit::{self, Entry};
use crate::fapi::{body_loc, check_str, http, Fail, Fields, Res};
use crate::state::AppState;
use crate::Ctx;
use axum::{
    body::Body,
    http::{header, HeaderValue, StatusCode},
    response::Response,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub type Tx = sqlx::Transaction<'static, sqlx::Postgres>;

/// The identity headers a route reads (`Header(default=None, alias=...)`).
pub struct Actor {
    pub id: Option<String>,
    pub name: Option<String>,
    pub real_role: Option<String>,
    pub role: Option<String>,
}

impl Actor {
    pub fn of(c: &Ctx) -> Actor {
        let h = |n: &str| crate::fapi::header_str(&c.headers, n);
        Actor {
            id: h("x-user-id"),
            name: h("x-user-name"),
            real_role: h("x-user-real-role"),
            role: h("x-user-role"),
        }
    }
    pub fn name_or_empty(&self) -> &str {
        self.name.as_deref().unwrap_or("")
    }
}

/// `_require_real_admin`.
pub fn require_real_admin(a: &Actor, what: &str) -> Res<()> {
    let effective = a.real_role.as_deref().or(a.role.as_deref());
    match effective {
        Some("admin") | Some("superadmin") => Ok(()),
        _ => http(
            403,
            format!("only an admin can change {what} — they decide which access rules and viewers cover a host"),
        ),
    }
}

/// `_audit_tags`: a tag change is its own critical audit entry, written before the commit.
pub async fn audit_tags(
    s: &AppState,
    a: &Actor,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Res<()> {
    if before == after {
        return Ok(());
    }
    let map = |m: &BTreeMap<String, String>| {
        Value::Object(m.iter().map(|(k, v)| (k.clone(), json!(v))).collect::<Map<_, _>>())
    };
    let set: Vec<&String> = after.iter().filter(|(k, v)| before.get(*k) != Some(*v)).map(|(k, _)| k).collect();
    let removed: Vec<&String> = before.keys().filter(|k| !after.contains_key(*k)).collect();
    let r = audit::log_action(
        s,
        Entry {
            user_id: a.id.as_deref(),
            username: a.name_or_empty(),
            action,
            resource_type,
            resource_id,
            details: Some(json!({"tags": map(after), "previous_tags": map(before), "set": set, "removed": removed})),
            result: Some("success"),
            critical: true,
            ..Default::default()
        },
    )
    .await;
    match r {
        Ok(()) => Ok(()),
        Err(_) => http(503, "the tag change could not be audited, so it was not saved"),
    }
}

/// A non-critical audit entry (`audit.log_action(... result="success")`).
pub async fn audit_ok(
    s: &AppState,
    a: &Actor,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    details: Option<Value>,
) {
    let _ = audit::log_action(
        s,
        Entry {
            user_id: a.id.as_deref(),
            username: a.name_or_empty(),
            action,
            resource_type,
            resource_id,
            details,
            result: Some("success"),
            ..Default::default()
        },
    )
    .await;
}

/// FastAPI's 204: no body, still the route's JSON content type.
pub fn no_content() -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::NO_CONTENT;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

pub fn tag_map(m: &BTreeMap<String, String>) -> Value {
    Value::Object(m.iter().map(|(k, v)| (k.clone(), json!(v))).collect())
}

/// `x is None` for an optional header, python's `or ""`.
pub fn is_blank(o: &Option<String>) -> bool {
    o.as_deref().is_none_or(str::is_empty)
}

impl Fields<'_> {
    /// `str | None = Field(default=None, min_length, max_length)`.
    pub fn opt_str_len(&mut self, name: &str, min: Option<usize>, max: Option<usize>) -> Option<Option<String>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => match check_str(v, body_loc(name), min, max) {
                Ok(s) => Some(Some(s)),
                Err(e) => {
                    self.errs.push(e);
                    None
                }
            },
        }
    }
    /// The field is present in the body (`model_fields_set`).
    pub fn is_set(&self, name: &str) -> bool {
        self.obj.contains_key(name)
    }
}

pub fn fail_unhandled<T>() -> Res<T> {
    Err(Fail::Unhandled)
}

/// Truncate to what Postgres keeps.
pub fn now() -> chrono::DateTime<chrono::Utc> {
    crate::models::now_us()
}
