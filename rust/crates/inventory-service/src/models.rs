//! Row types for the inventory database (app/models.py) and the JSON each one is returned as
//! (app/schemas.py): field order is pydantic's, datetimes are `...Z` (pydantic) or `+00:00` (isoformat).

use crate::fapi::{Fail, Res};
use crate::pyval;
use chrono::{DateTime, Timelike, Utc};
use serde_json::{json, Map, Value};
use sqlx::{postgres::PgRow, Row};

/// pydantic's JSON for an aware UTC datetime.
pub fn iso_z(t: DateTime<Utc>) -> String {
    let base = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    let us = t.nanosecond() / 1000;
    if us == 0 {
        format!("{base}Z")
    } else {
        format!("{base}.{us:06}Z")
    }
}

/// Python `datetime.isoformat()` of an aware UTC datetime.
pub fn isoformat(t: DateTime<Utc>) -> String {
    let base = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    let us = t.nanosecond() / 1000;
    if us == 0 {
        format!("{base}+00:00")
    } else {
        format!("{base}.{us:06}+00:00")
    }
}

/// `datetime.now(timezone.utc)`: microsecond precision, like the value Postgres will hold.
pub fn now_us() -> DateTime<Utc> {
    let n = Utc::now();
    n.with_nanosecond(n.nanosecond() / 1000 * 1000).unwrap_or(n)
}

pub fn z(t: Option<DateTime<Utc>>) -> Value {
    t.map_or(Value::Null, |t| json!(iso_z(t)))
}

/// A `created_at` the response model requires: a NULL there is a validation error in Python (a 500).
pub fn req_z(t: Option<DateTime<Utc>>) -> Res<Value> {
    t.map(|t| json!(iso_z(t))).ok_or(Fail::Unhandled)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A JSON column read as text and parsed (SQLAlchemy `JSON`).
pub fn json_col(text: Option<String>) -> Value {
    match text {
        Some(t) => pyval::loads(t.as_bytes()).unwrap_or(Value::Null),
        None => Value::Null,
    }
}

// ---------------------------------------------------------------- hosts

pub const HOST_COLS: &str = "id, zabbix_hostid, name, ip, port, os_type, host_type, gateway_order, enabled, zone_id, last_synced_at, is_reachable, last_ping_at, is_production, created_at";

#[derive(Clone, Debug)]
pub struct Host {
    pub id: String,
    pub zabbix_hostid: Option<String>,
    pub name: String,
    pub ip: String,
    pub port: i32,
    pub os_type: String,
    pub host_type: String,
    pub gateway_order: i32,
    pub enabled: bool,
    pub zone_id: Option<String>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub is_reachable: Option<bool>,
    pub last_ping_at: Option<DateTime<Utc>>,
    pub is_production: bool,
    pub created_at: Option<DateTime<Utc>>,
}

impl Host {
    pub fn from_row(r: &PgRow) -> Result<Host, sqlx::Error> {
        Ok(Host {
            id: r.try_get("id")?,
            zabbix_hostid: r.try_get("zabbix_hostid")?,
            name: r.try_get("name")?,
            ip: r.try_get("ip")?,
            port: r.try_get("port")?,
            os_type: r.try_get("os_type")?,
            host_type: r.try_get("host_type")?,
            gateway_order: r.try_get("gateway_order")?,
            enabled: r.try_get("enabled")?,
            zone_id: r.try_get("zone_id")?,
            last_synced_at: r.try_get("last_synced_at")?,
            is_reachable: r.try_get("is_reachable")?,
            last_ping_at: r.try_get("last_ping_at")?,
            is_production: r.try_get("is_production")?,
            created_at: r.try_get("created_at")?,
        })
    }
}

// ---------------------------------------------------------------- groups

#[derive(Clone, Debug)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub parent_id: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

impl Group {
    pub const COLS: &'static str = "id, name, description, parent_id, created_at";
    pub fn from_row(r: &PgRow) -> Result<Group, sqlx::Error> {
        Ok(Group {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            description: r.try_get("description")?,
            parent_id: r.try_get("parent_id")?,
            created_at: r.try_get("created_at")?,
        })
    }
}

// ---------------------------------------------------------------- zones

#[derive(Clone, Debug)]
pub struct Zone {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub parent_zone_id: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

impl Zone {
    pub const COLS: &'static str = "id, name, description, parent_zone_id, created_at";
    pub fn from_row(r: &PgRow) -> Result<Zone, sqlx::Error> {
        Ok(Zone {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            description: r.try_get("description")?,
            parent_zone_id: r.try_get("parent_zone_id")?,
            created_at: r.try_get("created_at")?,
        })
    }
    /// `ZoneOut`.
    pub fn out(&self) -> Res<Value> {
        let mut m = Map::new();
        m.insert("name".into(), json!(self.name));
        m.insert("description".into(), json!(self.description.clone().unwrap_or_default()));
        m.insert("parent_zone_id".into(), json!(self.parent_zone_id));
        m.insert("id".into(), json!(self.id));
        m.insert("created_at".into(), req_z(self.created_at)?);
        Ok(Value::Object(m))
    }
}

#[derive(Clone, Debug)]
pub struct Gateway {
    pub id: String,
    pub zone_id: Option<String>,
    pub name: String,
    pub host: String,
    pub port: i32,
    pub username: String,
    pub credential_id: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

impl Gateway {
    pub const COLS: &'static str = "id, zone_id, name, host, port, username, credential_id, created_at";
    pub fn from_row(r: &PgRow) -> Result<Gateway, sqlx::Error> {
        Ok(Gateway {
            id: r.try_get("id")?,
            zone_id: r.try_get("zone_id")?,
            name: r.try_get("name")?,
            host: r.try_get("host")?,
            port: r.try_get("port")?,
            username: r.try_get("username")?,
            credential_id: r.try_get("credential_id")?,
            created_at: r.try_get("created_at")?,
        })
    }
    /// `GatewayOut`.
    pub fn out(&self) -> Res<Value> {
        let mut m = Map::new();
        m.insert("zone_id".into(), json!(self.zone_id));
        m.insert("name".into(), json!(self.name));
        m.insert("host".into(), json!(self.host));
        m.insert("port".into(), json!(self.port));
        m.insert("username".into(), json!(self.username));
        m.insert("credential_id".into(), json!(self.credential_id));
        m.insert("id".into(), json!(self.id));
        m.insert("created_at".into(), req_z(self.created_at)?);
        Ok(Value::Object(m))
    }
}

// ---------------------------------------------------------------- credentials

#[derive(Clone, Debug)]
pub struct Cred {
    pub id: String,
    pub name: String,
    pub template_id: Option<String>,
    pub username: String,
    pub secret_type: String,
    pub secret_ciphertext: String,
    pub wrapped_dek: Option<String>,
    pub credential_scope: String,
    pub is_default: bool,
    pub is_sudo: bool,
    pub is_push_account: bool,
    pub strength_score: Option<i32>,
    pub last_rotated_at: Option<DateTime<Utc>>,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl Cred {
    pub const COLS: &'static str = "id, name, template_id, username, secret_type, secret_ciphertext, wrapped_dek, credential_scope, is_default, is_sudo, is_push_account, strength_score, last_rotated_at, created_at, updated_at";
    pub fn from_row(r: &PgRow) -> Result<Cred, sqlx::Error> {
        Ok(Cred {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            template_id: r.try_get("template_id")?,
            username: r.try_get("username")?,
            secret_type: r.try_get("secret_type")?,
            secret_ciphertext: r.try_get("secret_ciphertext")?,
            wrapped_dek: r.try_get("wrapped_dek")?,
            credential_scope: r.try_get("credential_scope")?,
            is_default: r.try_get("is_default")?,
            is_sudo: r.try_get("is_sudo")?,
            is_push_account: r.try_get("is_push_account")?,
            strength_score: r.try_get("strength_score")?,
            last_rotated_at: r.try_get("last_rotated_at")?,
            created_at: r.try_get("created_at")?,
            updated_at: r.try_get("updated_at")?,
        })
    }
    /// `CredentialOut` (no secret anywhere in it).
    pub fn out(&self, host_ids: Vec<String>) -> Res<Value> {
        let mut m = Map::new();
        m.insert("id".into(), json!(self.id));
        m.insert("name".into(), json!(self.name));
        m.insert("template_id".into(), json!(self.template_id));
        m.insert("username".into(), json!(self.username));
        m.insert("secret_type".into(), json!(self.secret_type));
        m.insert("credential_scope".into(), json!(self.credential_scope));
        m.insert("is_default".into(), json!(self.is_default));
        m.insert("is_sudo".into(), json!(self.is_sudo));
        m.insert("is_push_account".into(), json!(self.is_push_account));
        m.insert("strength_score".into(), json!(self.strength_score));
        m.insert("last_rotated_at".into(), z(self.last_rotated_at));
        m.insert("created_at".into(), req_z(self.created_at)?);
        m.insert("updated_at".into(), req_z(self.updated_at)?);
        m.insert("host_ids".into(), json!(host_ids));
        Ok(Value::Object(m))
    }
}

#[derive(Clone, Debug)]
pub struct Tmpl {
    pub id: String,
    pub name: String,
    pub secret_type: String,
    pub description: String,
    pub default_username: String,
    pub default_params: Value,
    pub push_enabled: bool,
    pub rotation_days: Option<i32>,
    pub secret_ciphertext: Option<String>,
    pub wrapped_dek: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

impl Tmpl {
    pub const COLS: &'static str = "id, name, secret_type, description, default_username, default_params::text AS default_params, push_enabled, rotation_days, secret_ciphertext, wrapped_dek, created_at";
    pub fn from_row(r: &PgRow) -> Result<Tmpl, sqlx::Error> {
        Ok(Tmpl {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            secret_type: r.try_get("secret_type")?,
            description: r.try_get("description")?,
            default_username: r.try_get("default_username")?,
            default_params: json_col(r.try_get("default_params")?),
            push_enabled: r.try_get("push_enabled")?,
            rotation_days: r.try_get("rotation_days")?,
            secret_ciphertext: r.try_get("secret_ciphertext")?,
            wrapped_dek: r.try_get("wrapped_dek")?,
            created_at: r.try_get("created_at")?,
        })
    }
    /// `has_secret`: `bool(secret_ciphertext)`.
    pub fn has_secret(&self) -> bool {
        self.secret_ciphertext.as_deref().is_some_and(|s| !s.is_empty())
    }
    /// `CredentialTemplateOut`.
    pub fn out(&self) -> Res<Value> {
        if !self.default_params.is_object() {
            return Err(Fail::Unhandled);
        }
        let mut m = Map::new();
        m.insert("name".into(), json!(self.name));
        m.insert("secret_type".into(), json!(self.secret_type));
        m.insert("description".into(), json!(self.description));
        m.insert("default_username".into(), json!(self.default_username));
        m.insert("default_params".into(), self.default_params.clone());
        m.insert("push_enabled".into(), json!(self.push_enabled));
        m.insert("rotation_days".into(), json!(self.rotation_days));
        m.insert("id".into(), json!(self.id));
        m.insert("created_at".into(), req_z(self.created_at)?);
        m.insert("has_secret".into(), json!(self.has_secret()));
        Ok(Value::Object(m))
    }
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub id: String,
    pub credential_id: String,
    pub rotation_days: i32,
    pub rotation_mode: String,
    pub last_rotated_at: Option<DateTime<Utc>>,
    pub next_rotation_due: Option<DateTime<Utc>>,
    pub enabled: bool,
}

impl Policy {
    pub const COLS: &'static str = "id, credential_id, rotation_days, rotation_mode, last_rotated_at, next_rotation_due, enabled";
    pub fn from_row(r: &PgRow) -> Result<Policy, sqlx::Error> {
        Ok(Policy {
            id: r.try_get("id")?,
            credential_id: r.try_get("credential_id")?,
            rotation_days: r.try_get("rotation_days")?,
            rotation_mode: r.try_get("rotation_mode")?,
            last_rotated_at: r.try_get("last_rotated_at")?,
            next_rotation_due: r.try_get("next_rotation_due")?,
            enabled: r.try_get("enabled")?,
        })
    }
}

/// Python `==` between two JSON documents (1 == 1.0 == True), for "did this column change".
pub fn py_eq(a: &Value, b: &Value) -> bool {
    fn num(v: &Value) -> Option<f64> {
        match v {
            Value::Bool(x) => Some(*x as i64 as f64),
            Value::Number(n) => n.as_f64(),
            _ => None,
        }
    }
    match (a, b) {
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| py_eq(p, q)),
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| py_eq(v, w)))
        }
        _ => match (num(a), num(b)) {
            (Some(p), Some(q)) => p == q,
            _ => a == b,
        },
    }
}
