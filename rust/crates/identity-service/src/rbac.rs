//! rbacresolve.py + grouppolicy.py: effective roles, effective group policies, login-IP policy.

use crate::{fapi::Res, util, S};
use ipnet::IpNet;
use serde_json::Value;
use sqlx::Row;
use std::{collections::HashSet, net::IpAddr, str::FromStr};

/// direct za_user_roles U roles of every group the user is in, merged by precedence.
pub async fn effective_roles(s: &S, user_id: &str) -> Res<Vec<String>> {
    let direct: Vec<String> = sqlx::query_scalar(
        "SELECT r.name FROM za_roles r JOIN za_user_roles ur ON r.id = ur.role_id WHERE ur.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(&s.db)
    .await?;
    let grp: Vec<String> = sqlx::query_scalar(
        "SELECT r.name FROM za_roles r JOIN za_group_roles gr ON r.id = gr.role_id \
         JOIN za_user_group_members m ON m.group_id = gr.group_id WHERE m.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(&s.db)
    .await?;
    Ok(sr_rbaccore::merge_roles(&direct, &grp))
}

/// Ids of users that hold a role bypassing authz (admin/superadmin) directly or via a group.
pub async fn users_with_bypass_role(s: &S) -> Res<HashSet<String>> {
    let names: Vec<String> = sr_rbaccore::authz_bypass_role_names()
        .into_iter()
        .map(String::from)
        .collect();
    let mut out = HashSet::new();
    let direct: Vec<String> = sqlx::query_scalar(
        "SELECT ur.user_id FROM za_user_roles ur JOIN za_roles r ON r.id = ur.role_id WHERE r.name = ANY($1)",
    )
    .bind(&names)
    .fetch_all(&s.db)
    .await?;
    out.extend(direct);
    let via: Vec<String> = sqlx::query_scalar(
        "SELECT m.user_id FROM za_user_group_members m JOIN za_group_roles gr ON gr.group_id = m.group_id \
         JOIN za_roles r ON r.id = gr.role_id WHERE r.name = ANY($1)",
    )
    .bind(&names)
    .fetch_all(&s.db)
    .await?;
    out.extend(via);
    Ok(out)
}

async fn group_policy_docs(s: &S, user_id: &str) -> Res<Vec<(String, Value)>> {
    let rows = sqlx::query(
        "SELECT g.id, g.policies FROM za_user_groups g JOIN za_user_group_members m ON m.group_id = g.id WHERE m.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(&s.db)
    .await?;
    let mut v = Vec::new();
    for r in rows {
        let id: String = r.try_get("id")?;
        let p: Option<Value> = r.try_get("policies")?;
        v.push((id, p.unwrap_or(Value::Null)));
    }
    Ok(v)
}

fn flag(doc: &Value, k: &str) -> bool {
    util::truthy(doc.get(k))
}

pub struct GroupPolicies {
    pub mfa_enforced: bool,
    pub setup_wizard: bool,
    pub single_session_enabled: bool,
}

pub async fn effective_group_policies(s: &S, user_id: &str) -> Res<GroupPolicies> {
    let docs = group_policy_docs(s, user_id).await?;
    Ok(GroupPolicies {
        mfa_enforced: docs.iter().any(|(_, d)| flag(d, "mfa_enforced")),
        setup_wizard: docs.iter().any(|(_, d)| flag(d, "setup_wizard")),
        single_session_enabled: docs.iter().any(|(_, d)| flag(d, "single_session_enabled")),
    })
}

/// Python `ipaddress.ip_network(cidr, strict=False)`: also a bare address (-> /32 or /128).
fn parse_net(cidr: &str) -> Option<IpNet> {
    if let Ok(n) = IpNet::from_str(cidr) {
        return Some(n);
    }
    if let Ok(a) = IpAddr::from_str(cidr) {
        return Some(IpNet::from(a));
    }
    None
}

fn matches_any(addr: IpAddr, cidrs: &[String]) -> bool {
    cidrs
        .iter()
        .any(|c| parse_net(c).is_some_and(|n| n.contains(&addr)))
}

/// Most-restrictive-wins across the user's own allowlist and every enabled group's.
pub async fn ip_login_allowed(
    s: &S,
    user_id: &str,
    ip_restriction_enabled: bool,
    allowed_ips: &[String],
    client_ip: &str,
) -> Res<bool> {
    let mut constraints: Vec<Vec<String>> = Vec::new();
    if ip_restriction_enabled && !allowed_ips.is_empty() {
        constraints.push(allowed_ips.to_vec());
    }
    let docs = group_policy_docs(s, user_id).await?;
    let active: Vec<String> = docs
        .into_iter()
        .filter(|(_, d)| flag(d, "ip_restriction_enabled"))
        .map(|(id, _)| id)
        .collect();
    if !active.is_empty() {
        let rows = sqlx::query("SELECT cidrs FROM za_group_ip_restrictions WHERE group_id = ANY($1)")
            .bind(&active)
            .fetch_all(&s.db)
            .await?;
        for r in rows {
            let c: Option<Value> = r.try_get("cidrs")?;
            let l = util::str_list(&c);
            if !l.is_empty() {
                constraints.push(l);
            }
        }
    }
    if constraints.is_empty() {
        return Ok(true);
    }
    if client_ip.is_empty() {
        return Ok(false);
    }
    let Ok(addr) = IpAddr::from_str(client_ip) else {
        return Ok(false);
    };
    Ok(constraints.iter().all(|c| matches_any(addr, c)))
}

/// Recipient emails for a notification of `severity` across the user's groups.
pub async fn notify_recipients(s: &S, user_id: &str, severity: &str) -> Res<Vec<String>> {
    let rank = |x: &str| match x {
        "info" => Some(0),
        "medium" => Some(1),
        "critical" => Some(2),
        _ => None,
    };
    let docs = group_policy_docs(s, user_id).await?;
    let ids: Vec<String> = docs
        .into_iter()
        .filter(|(_, d)| flag(d, "notifications_enabled"))
        .map(|(id, _)| id)
        .collect();
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let rows = sqlx::query("SELECT emails, min_severity FROM za_group_notify_config WHERE group_id = ANY($1)")
        .bind(&ids)
        .fetch_all(&s.db)
        .await?;
    let sev = rank(severity).unwrap_or(0);
    let mut out = std::collections::BTreeSet::new();
    for r in rows {
        let ms: String = r.try_get("min_severity")?;
        if sev >= rank(&ms).unwrap_or(1) {
            let e: Option<Value> = r.try_get("emails")?;
            out.extend(util::str_list(&e));
        }
    }
    Ok(out.into_iter().collect())
}
