//! app/api/zones.py: zones, their gateways, the ProxyJump chain.

use crate::deps;
use crate::fapi::{http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res};
use crate::models::{new_id, Gateway, Host, Zone, HOST_COLS};
use crate::util::no_content;
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Value};
use sqlx::{PgConnection, Row};
use std::collections::HashSet;
use std::time::{Duration, Instant};

async fn one_zone(c: &mut PgConnection, id: &str) -> Res<Option<Zone>> {
    let r = sqlx::query(&format!("SELECT {} FROM za_zones WHERE id = $1", Zone::COLS)).bind(id).fetch_optional(&mut *c).await?;
    Ok(match r {
        Some(r) => Some(Zone::from_row(&r)?),
        None => None,
    })
}

async fn one_gw(c: &mut PgConnection, id: &str, zone: Option<&str>) -> Res<Option<Gateway>> {
    let r = match zone {
        Some(z) => sqlx::query(&format!("SELECT {} FROM za_gateways WHERE id = $1 AND zone_id = $2", Gateway::COLS)).bind(id).bind(z).fetch_optional(&mut *c).await?,
        None => sqlx::query(&format!("SELECT {} FROM za_gateways WHERE id = $1", Gateway::COLS)).bind(id).fetch_optional(&mut *c).await?,
    };
    Ok(match r {
        Some(r) => Some(Gateway::from_row(&r)?),
        None => None,
    })
}

/// `_validate_parent_zone`.
async fn validate_parent(c: &mut PgConnection, zone_id: Option<&str>, parent: Option<&str>) -> Res<()> {
    let Some(parent) = parent.filter(|p| !p.is_empty()) else { return Ok(()) };
    if Some(parent) == zone_id {
        return http(400, "zone cannot be its own parent");
    }
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_zones WHERE id = $1").bind(parent).fetch_optional(&mut *c).await?;
    if found.is_none() {
        return http(400, "parent zone not found");
    }
    let mut cur: Option<String> = Some(parent.to_string());
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(id) = cur.clone().filter(|i| !i.is_empty() && !seen.contains(i)) {
        if Some(id.as_str()) == zone_id {
            return http(400, "parent assignment would create a zone cycle");
        }
        seen.insert(id.clone());
        let row: Option<Option<String>> = sqlx::query_scalar("SELECT parent_zone_id FROM za_zones WHERE id = $1").bind(&id).fetch_optional(&mut *c).await?;
        cur = row.flatten();
    }
    Ok(())
}

struct ZoneIn {
    name: String,
    description: String,
    parent: Option<String>,
}

fn parse_zone(b: &Body_) -> Res<ZoneIn> {
    if let Some(e) = model_input_error(b) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(o)) = b else { return Err(Fail::Unhandled) };
    let mut f = Fields::new(o);
    let name = f.req_str("name", None, None);
    let description = f.def_str("description", "", None);
    let parent = f.opt_str("parent_zone_id");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let g = || Fail::Unhandled;
    Ok(ZoneIn { name: name.ok_or_else(g)?, description: description.ok_or_else(g)?, parent: parent.ok_or_else(g)? })
}

struct GwIn {
    name: String,
    host: String,
    port: i32,
    username: String,
    credential_id: Option<String>,
}

fn parse_gw(b: &Body_) -> Res<GwIn> {
    if let Some(e) = model_input_error(b) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(o)) = b else { return Err(Fail::Unhandled) };
    let mut f = Fields::new(o);
    let _zone = f.opt_str("zone_id");
    let name = f.req_str("name", None, None);
    let host = f.req_str("host", None, None);
    let port = f.def_int("port", 22);
    let username = f.def_str("username", "", None);
    let credential_id = f.opt_str("credential_id");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let g = || Fail::Unhandled;
    Ok(GwIn {
        name: name.ok_or_else(g)?,
        host: host.ok_or_else(g)?,
        port: i32::try_from(port.ok_or_else(g)?).map_err(|_| Fail::Unhandled)?,
        username: username.ok_or_else(g)?,
        credential_id: credential_id.ok_or_else(g)?,
    })
}

pub async fn list_zones(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::current_user_id(c)?;
    let rows = sqlx::query(&format!("SELECT {} FROM za_zones", Zone::COLS)).fetch_all(&c.s.db).await?;
    let out: Vec<Value> = rows.iter().map(|r| Zone::from_row(r)?.out()).collect::<Res<_>>()?;
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn create_zone(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let p = parse_zone(&body)?;
    let mut tx = c.s.db.begin().await?;
    let clash = sqlx::query("SELECT id FROM za_zones WHERE name = $1").bind(&p.name).fetch_optional(&mut *tx).await?;
    if clash.is_some() {
        return http(409, "zone name already exists");
    }
    validate_parent(&mut tx, None, p.parent.as_deref()).await?;
    let id = new_id();
    sqlx::query("INSERT INTO za_zones (id, name, description, parent_zone_id) VALUES ($1,$2,$3,$4)").bind(&id).bind(&p.name).bind(&p.description).bind(&p.parent).execute(&mut *tx).await?;
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let z = one_zone(&mut conn, &id).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(201, &z.out()?))
}

pub async fn update_zone(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let p = parse_zone(&body)?;
    let mut tx = c.s.db.begin().await?;
    if one_zone(&mut tx, id).await?.is_none() {
        return http(404, "zone not found");
    }
    validate_parent(&mut tx, Some(id), p.parent.as_deref()).await?;
    sqlx::query("UPDATE za_zones SET name=$1, description=$2, parent_zone_id=$3 WHERE id=$4").bind(&p.name).bind(&p.description).bind(&p.parent).bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let z = one_zone(&mut conn, id).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(200, &z.out()?))
}

pub async fn gateway_chain(c: &Ctx, zone_id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    let mut conn = c.s.db.acquire().await?;
    let mut zones: Vec<Zone> = vec![];
    let mut seen: HashSet<String> = HashSet::new();
    let mut cur: Option<String> = Some(zone_id.to_string());
    while let Some(id) = cur.clone().filter(|i| !i.is_empty() && !seen.contains(i)) {
        seen.insert(id.clone());
        let Some(z) = one_zone(&mut conn, &id).await? else { break };
        cur = z.parent_zone_id.clone();
        zones.push(z);
    }
    zones.reverse();
    let mut hops: Vec<Value> = vec![];
    let mut seen_ep: HashSet<(String, i64)> = HashSet::new();
    let mut skipped: Vec<String> = vec![];
    for z in &zones {
        let rows = sqlx::query(&format!(
            "SELECT {HOST_COLS} FROM za_hosts WHERE zone_id = $1 AND host_type = 'gateway' AND enabled IS true ORDER BY gateway_order, created_at"
        ))
        .bind(&z.id)
        .fetch_all(&mut *conn)
        .await?;
        let mut cands: Vec<(String, String, i32, String, Option<String>, Option<String>)> = vec![];
        for r in &rows {
            let h = Host::from_row(r)?;
            let link: Option<String> = sqlx::query_scalar("SELECT credential_id FROM za_credential_host_links WHERE host_id = $1 LIMIT 1").bind(&h.id).fetch_optional(&mut *conn).await?;
            cands.push((h.id.clone(), h.ip.clone(), h.port, String::new(), link, Some(h.id)));
        }
        if cands.is_empty() {
            let rows = sqlx::query(&format!("SELECT {} FROM za_gateways WHERE zone_id = $1 ORDER BY created_at", Gateway::COLS)).bind(&z.id).fetch_all(&mut *conn).await?;
            for r in &rows {
                let g = Gateway::from_row(r)?;
                cands.push((g.id, g.host, g.port, g.username, g.credential_id, None));
            }
        }
        for (id, host, port, username, cred, host_id) in cands {
            let ep = (crate::pyval::py_strip(&host).to_lowercase(), if port == 0 { 22 } else { port as i64 });
            if !seen_ep.insert(ep) {
                skipped.push(format!("{} ({})", z.name, host));
                continue;
            }
            hops.push(json!({"id": id, "host": host, "port": port, "username": username, "credential_id": cred, "host_id": host_id, "zone_id": z.id, "zone_name": z.name}));
        }
    }
    Ok(json_response(200, &json!({"chain": hops, "skipped_duplicate_gateways": skipped})))
}

pub async fn delete_zone(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let mut tx = c.s.db.begin().await?;
    if one_zone(&mut tx, id).await?.is_none() {
        return http(404, "zone not found");
    }
    // the ORM nulls the children's zone before it deletes the zone (no cascade on the relationships)
    sqlx::query("UPDATE za_gateways SET zone_id = NULL WHERE zone_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("UPDATE za_hosts SET zone_id = NULL WHERE zone_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM za_zones WHERE id = $1").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(no_content())
}

pub async fn gateway_internal(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(g) = one_gw(&mut conn, id, None).await? else { return http(404, "gateway not found") };
    Ok(json_response(200, &g.out()?))
}

pub async fn list_gateways(c: &Ctx, zone_id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::current_user_id(c)?;
    let rows = sqlx::query(&format!("SELECT {} FROM za_gateways WHERE zone_id = $1", Gateway::COLS)).bind(zone_id).fetch_all(&c.s.db).await?;
    let out: Vec<Value> = rows.iter().map(|r| Gateway::from_row(r)?.out()).collect::<Res<_>>()?;
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn create_gateway(c: &Ctx, zone_id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let p = parse_gw(&body)?;
    let mut tx = c.s.db.begin().await?;
    if one_zone(&mut tx, zone_id).await?.is_none() {
        return http(404, "zone not found");
    }
    let id = new_id();
    sqlx::query("INSERT INTO za_gateways (id, zone_id, name, host, port, username, credential_id) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(&id)
        .bind(zone_id)
        .bind(&p.name)
        .bind(&p.host)
        .bind(p.port)
        .bind(&p.username)
        .bind(&p.credential_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let g = one_gw(&mut conn, &id, None).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(201, &g.out()?))
}

pub async fn update_gateway(c: &Ctx, zone_id: &str, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let p = parse_gw(&body)?;
    let mut tx = c.s.db.begin().await?;
    if one_gw(&mut tx, id, Some(zone_id)).await?.is_none() {
        return http(404, "gateway not found");
    }
    sqlx::query("UPDATE za_gateways SET zone_id=$1, name=$2, host=$3, port=$4, username=$5, credential_id=$6 WHERE id=$7")
        .bind(zone_id)
        .bind(&p.name)
        .bind(&p.host)
        .bind(p.port)
        .bind(&p.username)
        .bind(&p.credential_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let g = one_gw(&mut conn, id, None).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(200, &g.out()?))
}

pub async fn delete_gateway(c: &Ctx, zone_id: &str, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let mut tx = c.s.db.begin().await?;
    if one_gw(&mut tx, id, Some(zone_id)).await?.is_none() {
        return http(404, "gateway not found");
    }
    sqlx::query("DELETE FROM za_gateways WHERE id = $1").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(no_content())
}

pub async fn test_gateway(c: &Ctx, zone_id: &str, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(g) = one_gw(&mut conn, id, Some(zone_id)).await? else { return http(404, "gateway not found") };
    drop(conn);
    let start = Instant::now();
    let port = if g.port == 0 { 22 } else { g.port };
    let (reachable, error) = match tokio::time::timeout(Duration::from_secs(5), crate::hosts::tcp_probe(&g.host, port)).await {
        Err(_) => (false, "Connection timed out".to_string()),
        Ok(Ok(())) => (true, String::new()),
        Ok(Err(e)) => (false, e),
    };
    let latency = (start.elapsed().as_secs_f64() * 1000.0) as i64;
    let _ = Row::columns;
    Ok(json_response(200, &json!({"gateway_id": id, "reachable": reachable, "latency_ms": latency, "error": error})))
}
