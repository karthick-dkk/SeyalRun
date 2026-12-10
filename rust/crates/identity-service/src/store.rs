//! Shared DB readers used by several route groups: users, settings rows, module/integration state.

use crate::{fapi::Res, S};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, Row};

pub struct UserRow {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub zabbix_userid: Option<String>,
    pub role_id: Option<String>,
    pub password_hash: String,
    pub must_change_password: bool,
    pub is_active: bool,
    pub totp_secret: String,
    pub totp_secret_dek: Option<String>,
    pub totp_enabled: bool,
    pub mfa_method: Option<String>,
    pub setup_completed: bool,
    pub allowed_ips: Option<Value>,
    pub ip_restriction_enabled: bool,
    pub single_session_enabled: bool,
    pub is_service_account: bool,
    pub account_type: String,
    pub created_at: Option<DateTime<Utc>>,
}

pub const USER_COLS: &str = "id, username, display_name, email, zabbix_userid, role_id, password_hash, must_change_password, is_active, totp_secret, totp_secret_dek, totp_enabled, mfa_method, setup_completed, allowed_ips, ip_restriction_enabled, single_session_enabled, is_service_account, account_type, created_at";

impl UserRow {
    pub fn from_row(r: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(UserRow {
            id: r.try_get("id")?,
            username: r.try_get("username")?,
            display_name: r.try_get("display_name")?,
            email: r.try_get("email")?,
            zabbix_userid: r.try_get("zabbix_userid")?,
            role_id: r.try_get("role_id")?,
            password_hash: r.try_get("password_hash")?,
            must_change_password: r.try_get("must_change_password")?,
            is_active: r.try_get("is_active")?,
            totp_secret: r.try_get("totp_secret")?,
            totp_secret_dek: r.try_get("totp_secret_dek")?,
            totp_enabled: r.try_get("totp_enabled")?,
            mfa_method: r.try_get("mfa_method")?,
            setup_completed: r.try_get("setup_completed")?,
            allowed_ips: r.try_get("allowed_ips")?,
            ip_restriction_enabled: r.try_get("ip_restriction_enabled")?,
            single_session_enabled: r.try_get("single_session_enabled")?,
            is_service_account: r.try_get("is_service_account")?,
            account_type: r.try_get("account_type")?,
            created_at: r.try_get("created_at")?,
        })
    }
    pub fn allowed_ips_list(&self) -> Vec<String> {
        crate::util::str_list(&self.allowed_ips)
    }
}

pub async fn user_by_id(s: &S, id: &str) -> Res<Option<UserRow>> {
    let r = sqlx::query(&format!("SELECT {USER_COLS} FROM za_users WHERE id = $1"))
        .bind(id)
        .fetch_optional(&s.db)
        .await?;
    Ok(r.map(|r| UserRow::from_row(&r)).transpose()?)
}

pub async fn user_by_username(s: &S, name: &str) -> Res<Option<UserRow>> {
    let r = sqlx::query(&format!("SELECT {USER_COLS} FROM za_users WHERE username = $1"))
        .bind(name)
        .fetch_optional(&s.db)
        .await?;
    Ok(r.map(|r| UserRow::from_row(&r)).transpose()?)
}

/// `_get_value`: the JSON object stored under a za_settings key ({} when absent or not a dict).
pub async fn setting_value(s: &S, key: &str) -> Res<Value> {
    let r: Option<Option<Value>> = sqlx::query_scalar("SELECT value FROM za_settings WHERE key = $1")
        .bind(key)
        .fetch_optional(&s.db)
        .await?;
    Ok(match r.flatten() {
        Some(v @ Value::Object(_)) => v,
        _ => json!({}),
    })
}

/// `_PLATFORM_DEFAULTS` (PlatformSettingsIn().model_dump()).
pub fn platform_defaults() -> Value {
    json!({
        "rate_limit_requests": 600, "rate_limit_window_seconds": 60, "session_idle_minutes": 30,
        "session_absolute_hours": 8, "log_level": "INFO", "elevated_session_minutes": 30,
        "authorization_default_ttl_days": 90, "app_public_url": "", "default_timezone": "Asia/Kolkata",
    })
}

/// `{**defaults, **stored}` for a settings document.
pub fn merged(defaults: Value, stored: Value) -> Value {
    let mut base = match defaults {
        Value::Object(m) => m,
        _ => Default::default(),
    };
    if let Value::Object(m) = stored {
        for (k, v) in m {
            base.insert(k, v);
        }
    }
    Value::Object(base)
}

/// integrations.get_integration_state: stored dict with `disabled` and `config` defaulted.
pub async fn integration_state(s: &S) -> Res<Value> {
    let mut v = setting_value(s, "integrations").await?;
    let m = v.as_object_mut().unwrap();
    m.entry("disabled").or_insert_with(|| json!({}));
    m.entry("config").or_insert_with(|| json!({}));
    Ok(v)
}

/// modules.module_enabled.
pub async fn module_enabled(s: &S, key: &str) -> Res<bool> {
    let st = setting_value(s, "modules").await?;
    sr_modules::is_enabled(&st, key).map_err(|e| {
        tracing::error!("modules state: {e}");
        crate::fapi::Fail::Unhandled
    })
}
