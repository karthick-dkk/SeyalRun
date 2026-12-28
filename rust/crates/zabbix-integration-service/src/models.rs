//! za_zabbix_trigger_bindings (app/models.py). Alembic owns the schema.

use crate::fapi::{Fail, Res};
use crate::pyval::{self, truthy};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sqlx::{PgPool, Row};

pub const COLS: &str = "id, name, job_template_id, zabbix_triggerid, zabbix_trigger_name, \
    zabbix_host_group, severity_min, target_scope, post_result_to_zabbix, \
    extra_vars::text AS extra_vars, enabled, created_by, editor_ids::text AS editor_ids, created_at";

#[derive(Clone, Debug)]
pub struct Binding {
    pub id: String,
    pub name: String,
    pub job_template_id: String,
    pub zabbix_triggerid: Option<String>,
    pub zabbix_trigger_name: Option<String>,
    pub zabbix_host_group: Option<String>,
    pub severity_min: i32,
    pub target_scope: String,
    pub post_result_to_zabbix: bool,
    pub extra_vars: Value,
    pub enabled: bool,
    pub created_by: Option<String>,
    pub editor_ids: Option<Value>,
    pub created_at: Option<DateTime<Utc>>,
}

fn json_col(text: Option<String>) -> Option<Value> {
    text.map(|t| pyval::loads(t.as_bytes()).unwrap_or(Value::Null))
}

impl Binding {
    pub fn from_row(r: &sqlx::postgres::PgRow) -> Result<Binding, sqlx::Error> {
        Ok(Binding {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            job_template_id: r.try_get("job_template_id")?,
            zabbix_triggerid: r.try_get("zabbix_triggerid")?,
            zabbix_trigger_name: r.try_get("zabbix_trigger_name")?,
            zabbix_host_group: r.try_get("zabbix_host_group")?,
            severity_min: r.try_get("severity_min")?,
            target_scope: r.try_get("target_scope")?,
            post_result_to_zabbix: r.try_get("post_result_to_zabbix")?,
            extra_vars: json_col(r.try_get("extra_vars")?).unwrap_or(Value::Null),
            enabled: r.try_get("enabled")?,
            created_by: r.try_get("created_by")?,
            editor_ids: json_col(r.try_get("editor_ids")?),
            created_at: r.try_get("created_at")?,
        })
    }

    /// `_out`: the JSON every binding route returns.
    pub fn out(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), json!(self.id));
        m.insert("name".into(), json!(self.name));
        m.insert("job_template_id".into(), json!(self.job_template_id));
        m.insert("zabbix_triggerid".into(), json!(self.zabbix_triggerid));
        m.insert(
            "zabbix_trigger_name".into(),
            json!(self.zabbix_trigger_name),
        );
        m.insert("zabbix_host_group".into(), json!(self.zabbix_host_group));
        m.insert("severity_min".into(), json!(self.severity_min));
        m.insert("target_scope".into(), json!(self.target_scope));
        m.insert(
            "post_result_to_zabbix".into(),
            json!(self.post_result_to_zabbix),
        );
        m.insert("extra_vars".into(), self.extra_vars.clone());
        m.insert("enabled".into(), json!(self.enabled));
        m.insert(
            "created_at".into(),
            self.created_at
                .map(isoformat)
                .map_or(Value::Null, Value::String),
        );
        Value::Object(m)
    }

    /// `binding_accountable_ids`: who configured this binding (barred from approving its runs).
    pub fn accountable_ids(&self) -> Vec<Value> {
        let mut out: Vec<Value> = Vec::new();
        let mut cands: Vec<Value> = Vec::new();
        if let Some(c) = &self.created_by {
            cands.push(json!(c));
        }
        if let Some(Value::Array(a)) = &self.editor_ids {
            cands.extend(a.iter().cloned());
        }
        for u in cands {
            if truthy(&u) && !out.contains(&u) {
                out.push(u);
            }
        }
        out
    }

    pub fn extra_vars_map(&self) -> Res<Map<String, Value>> {
        match &self.extra_vars {
            Value::Object(m) => Ok(m.clone()),
            _ => Err(Fail::Unhandled), // `{**None}` raises TypeError
        }
    }
}

/// Python `datetime.isoformat()` of an aware UTC datetime.
pub fn isoformat(t: DateTime<Utc>) -> String {
    let base = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    let micros = t.timestamp_subsec_micros();
    if micros == 0 {
        format!("{base}+00:00")
    } else {
        format!("{base}.{micros:06}+00:00")
    }
}

/// `with_editor`: the editors so far plus this user, once; never removes anyone.
pub fn with_editor(editor_ids: &Option<Value>, user_id: &str) -> Vec<Value> {
    let mut ids: Vec<Value> = match editor_ids {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    };
    let u = json!(user_id);
    if !user_id.is_empty() && !ids.contains(&u) {
        ids.push(u);
    }
    ids
}

pub async fn enabled_bindings(db: &PgPool) -> Result<Vec<Binding>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {COLS} FROM za_zabbix_trigger_bindings WHERE enabled IS true"
    ))
    .fetch_all(db)
    .await?;
    rows.iter().map(Binding::from_row).collect()
}

pub async fn get_binding(db: &PgPool, id: &str) -> Result<Option<Binding>, sqlx::Error> {
    let row = sqlx::query(&format!(
        "SELECT {COLS} FROM za_zabbix_trigger_bindings WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await?;
    row.as_ref().map(Binding::from_row).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn isoformat_drops_zero_microseconds_like_python() {
        let t = Utc.with_ymd_and_hms(2026, 12, 9, 17, 11, 0).unwrap();
        assert_eq!(isoformat(t), "2026-12-09T17:11:00+00:00");
        let t = t + chrono::Duration::microseconds(591687);
        assert_eq!(isoformat(t), "2026-12-09T17:11:00.591687+00:00");
        let t =
            Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap() + chrono::Duration::microseconds(70);
        assert_eq!(isoformat(t), "2026-01-02T03:04:05.000070+00:00");
    }

    #[test]
    fn editors_only_grow() {
        let e = Some(json!(["a"]));
        assert_eq!(with_editor(&e, "b"), vec![json!("a"), json!("b")]);
        assert_eq!(with_editor(&e, "a"), vec![json!("a")]);
        assert_eq!(with_editor(&None, "b"), vec![json!("b")]);
        assert_eq!(with_editor(&e, ""), vec![json!("a")]);
    }
}
