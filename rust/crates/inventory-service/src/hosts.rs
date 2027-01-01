//! app/api/hosts.py: hosts, host groups, tags, reachability tests, the Zabbix sync.

use crate::deps::{self, hdr};
use crate::fapi::{body_loc, check_str, http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res, VErr};
use crate::grouptree::{descendants, parent_error, Parents};
use crate::models::{iso_z, isoformat, new_id, req_z, z, Group, Host, HOST_COLS};
use crate::pyval::{self, py_repr, py_strip, truthy};
use crate::util::{audit_ok, audit_tags, no_content, now, require_real_admin, tag_map, Actor, Tx};
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Map, Value};
use sqlx::{PgConnection, Row};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

pub type Tags = BTreeMap<String, String>;

// ------------------------------------------------------------------ tree

pub struct Tree {
    parents: HashMap<String, Option<String>>,
    names: HashMap<String, String>,
    group_tags: HashMap<String, Tags>,
    members: HashMap<String, Vec<String>>,
    host_tags: HashMap<String, Tags>,
}

impl Tree {
    fn effective(&self, host_id: &str) -> sr_hosttags::EffectiveTags {
        let empty = Tags::new();
        let none: Vec<String> = vec![];
        sr_hosttags::effective_tags(
            self.host_tags.get(host_id).unwrap_or(&empty),
            self.members.get(host_id).unwrap_or(&none),
            &self.parents,
            &self.group_tags,
            &self.names,
        )
    }
}

/// `_load_tree`: `host_ids` None = every host.
pub async fn load_tree(c: &mut PgConnection, host_ids: Option<&[String]>) -> Res<Tree> {
    let groups = sqlx::query("SELECT id, parent_id, name FROM za_host_groups").fetch_all(&mut *c).await?;
    let mut gtags: HashMap<String, Tags> = HashMap::new();
    for r in sqlx::query("SELECT group_id, tag_key, tag_value FROM za_host_group_tags").fetch_all(&mut *c).await? {
        gtags.entry(r.try_get("group_id")?).or_default().insert(r.try_get("tag_key")?, r.try_get("tag_value")?);
    }
    let (mq, tq) = match host_ids {
        None => (
            sqlx::query("SELECT host_id, group_id FROM za_host_group_members"),
            sqlx::query("SELECT host_id, tag_key, tag_value FROM za_host_tags"),
        ),
        Some(ids) => {
            let ids: Vec<String> = if ids.is_empty() { vec![String::new()] } else { ids.to_vec() };
            (
                sqlx::query("SELECT host_id, group_id FROM za_host_group_members WHERE host_id = ANY($1)").bind(ids.clone()),
                sqlx::query("SELECT host_id, tag_key, tag_value FROM za_host_tags WHERE host_id = ANY($1)").bind(ids),
            )
        }
    };
    let mut members: HashMap<String, Vec<String>> = HashMap::new();
    for r in mq.fetch_all(&mut *c).await? {
        members.entry(r.try_get("host_id")?).or_default().push(r.try_get("group_id")?);
    }
    let mut host_tags: HashMap<String, Tags> = HashMap::new();
    for r in tq.fetch_all(&mut *c).await? {
        host_tags.entry(r.try_get("host_id")?).or_default().insert(r.try_get("tag_key")?, r.try_get("tag_value")?);
    }
    let mut parents = HashMap::new();
    let mut names = HashMap::new();
    for r in &groups {
        let id: String = r.try_get("id")?;
        parents.insert(id.clone(), r.try_get::<Option<String>, _>("parent_id")?);
        names.insert(id, r.try_get("name")?);
    }
    Ok(Tree { parents, names, group_tags: gtags, members, host_tags })
}

pub async fn group_parents(c: &mut PgConnection) -> Res<Parents> {
    let mut out = HashMap::new();
    for r in sqlx::query("SELECT id, parent_id FROM za_host_groups").fetch_all(&mut *c).await? {
        out.insert(r.try_get("id")?, r.try_get::<Option<String>, _>("parent_id")?);
    }
    Ok(out)
}

fn host_out(h: &Host, t: &Tree) -> Res<Value> {
    let (eff, src) = t.effective(&h.id);
    let mut gids = t.members.get(&h.id).cloned().unwrap_or_default();
    gids.sort();
    let own = t.host_tags.get(&h.id).cloned().unwrap_or_default();
    let mut m = Map::new();
    m.insert("id".into(), json!(h.id));
    m.insert("zabbix_hostid".into(), json!(h.zabbix_hostid));
    m.insert("name".into(), json!(h.name));
    m.insert("ip".into(), json!(h.ip));
    m.insert("port".into(), json!(h.port));
    m.insert("os_type".into(), json!(h.os_type));
    m.insert("host_type".into(), json!(h.host_type));
    m.insert("gateway_order".into(), json!(h.gateway_order));
    m.insert("enabled".into(), json!(h.enabled));
    m.insert("zone_id".into(), json!(h.zone_id));
    m.insert("last_synced_at".into(), z(h.last_synced_at));
    m.insert("is_reachable".into(), json!(h.is_reachable));
    m.insert("last_ping_at".into(), z(h.last_ping_at));
    m.insert("created_at".into(), req_z(h.created_at)?);
    m.insert("group_ids".into(), json!(gids));
    m.insert("is_production".into(), json!(h.is_production));
    m.insert("tags".into(), tag_map(&own));
    m.insert("effective_tags".into(), tag_map(&eff));
    m.insert(
        "tag_sources".into(),
        Value::Object(src.into_iter().map(|(k, v)| (k, json!(v))).collect()),
    );
    Ok(Value::Object(m))
}

async fn one_host(c: &mut PgConnection, id: &str) -> Res<Option<Host>> {
    let r = sqlx::query(&format!("SELECT {HOST_COLS} FROM za_hosts WHERE id = $1")).bind(id).fetch_optional(&mut *c).await?;
    Ok(match r {
        Some(r) => Some(Host::from_row(&r)?),
        None => None,
    })
}

async fn host_out_of(c: &mut PgConnection, h: &Host) -> Res<Value> {
    let t = load_tree(c, Some(&[h.id.clone()])).await?;
    host_out(h, &t)
}

async fn group_out(c: &mut PgConnection, g: &Group) -> Res<Value> {
    let rows = sqlx::query("SELECT tag_key, tag_value FROM za_host_group_tags WHERE group_id = $1").bind(&g.id).fetch_all(&mut *c).await?;
    let mut tags = Tags::new();
    for r in rows {
        tags.insert(r.try_get("tag_key")?, r.try_get("tag_value")?);
    }
    group_json(g, &tags)
}

fn group_json(g: &Group, tags: &Tags) -> Res<Value> {
    let mut m = Map::new();
    m.insert("name".into(), json!(g.name));
    m.insert("description".into(), json!(g.description.clone().unwrap_or_default()));
    m.insert("parent_id".into(), json!(g.parent_id));
    m.insert("id".into(), json!(g.id));
    m.insert("created_at".into(), req_z(g.created_at)?);
    m.insert("tags".into(), tag_map(tags));
    Ok(Value::Object(m))
}

async fn one_group(c: &mut PgConnection, id: &str) -> Res<Option<Group>> {
    let r = sqlx::query(&format!("SELECT {} FROM za_host_groups WHERE id = $1", Group::COLS)).bind(id).fetch_optional(&mut *c).await?;
    Ok(match r {
        Some(r) => Some(Group::from_row(&r)?),
        None => None,
    })
}

/// `_replace_tags`: the owner's own tags are replaced; returns the previous ones.
async fn replace_tags(tx: &mut Tx, table: &str, owner_col: &str, owner: &str, tags: &Tags) -> Res<Tags> {
    let rows = sqlx::query(&format!("SELECT tag_key, tag_value FROM {table} WHERE {owner_col} = $1"))
        .bind(owner)
        .fetch_all(&mut **tx)
        .await?;
    let mut before = Tags::new();
    for r in rows {
        before.insert(r.try_get("tag_key")?, r.try_get("tag_value")?);
    }
    sqlx::query(&format!("DELETE FROM {table} WHERE {owner_col} = $1")).bind(owner).execute(&mut **tx).await?;
    insert_tags(tx, table, owner_col, owner, tags).await?;
    Ok(before)
}

async fn insert_tags(tx: &mut Tx, table: &str, owner_col: &str, owner: &str, tags: &Tags) -> Res<()> {
    for (k, v) in tags {
        sqlx::query(&format!("INSERT INTO {table} ({owner_col}, tag_key, tag_value) VALUES ($1,$2,$3)"))
            .bind(owner)
            .bind(k)
            .bind(v)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

// ------------------------------------------------------------------ bodies

pub struct HostIn {
    name: String,
    ip: String,
    port: i32,
    os_type: String,
    host_type: String,
    gateway_order: i32,
    enabled: bool,
    zone_id: Option<String>,
    zabbix_hostid: Option<String>,
    group_ids: Vec<String>,
    is_production: bool,
    tags: Option<Tags>,
}

fn to_tags(p: Vec<(String, String)>) -> Tags {
    p.into_iter().collect()
}

fn parse_host(b: &Body_) -> Result<HostIn, Vec<VErr>> {
    if let Some(e) = model_input_error(b) {
        return Err(vec![e]);
    }
    let Body_::Json(Value::Object(o)) = b else { return Err(vec![]) };
    let mut f = Fields::new(o);
    let name = f.req_str("name", Some(1), Some(200));
    let ip = f.req_str("ip", Some(1), Some(100));
    let port = f.def_int_bounded("port", 22, 1, 65535);
    let os_type = f.def_literal("os_type", "linux", &["linux", "windows"]);
    let host_type = f.def_literal("host_type", "server", &["server", "gateway"]);
    let gateway_order = f.def_int_bounded("gateway_order", 0, 0, 99);
    let enabled = f.def_bool("enabled", true);
    let zone_id = f.opt_str("zone_id");
    let zabbix_hostid = f.opt_str("zabbix_hostid");
    let group_ids = f.def_list_str("group_ids");
    let is_production = f.def_bool("is_production", false);
    let tags = f.opt_tags("tags");
    if !f.errs.is_empty() {
        return Err(f.errs);
    }
    (|| {
        Some(HostIn {
            name: name?,
            ip: ip?,
            port: port? as i32,
            os_type: os_type?,
            host_type: host_type?,
            gateway_order: gateway_order? as i32,
            enabled: enabled?,
            zone_id: zone_id?,
            zabbix_hostid: zabbix_hostid?,
            group_ids: group_ids?,
            is_production: is_production?,
            tags: tags?.map(to_tags),
        })
    })()
    .ok_or_default()
}

trait OkOrDefault<T> {
    fn ok_or_default(self) -> Result<T, Vec<VErr>>;
}
impl<T> OkOrDefault<T> for Option<T> {
    fn ok_or_default(self) -> Result<T, Vec<VErr>> {
        self.ok_or_else(Vec::new)
    }
}

/// Run a parser, then turn its errors into the one 422.
fn validated<T>(r: Result<T, Vec<VErr>>) -> Res<T> {
    r.map_err(|e| if e.is_empty() { Fail::Unhandled } else { Fail::Validation(e) })
}

struct GroupIn {
    name: String,
    description: String,
    parent_id: Option<String>,
    tags: Option<Tags>,
}

fn parse_group_create(b: &Body_) -> Result<GroupIn, Vec<VErr>> {
    if let Some(e) = model_input_error(b) {
        return Err(vec![e]);
    }
    let Body_::Json(Value::Object(o)) = b else { return Err(vec![]) };
    let mut f = Fields::new(o);
    let name = f.req_str("name", Some(1), Some(200));
    let description = f.def_str("description", "", None);
    let parent_id = f.opt_str("parent_id");
    let tags = f.opt_tags("tags");
    if !f.errs.is_empty() {
        return Err(f.errs);
    }
    (|| Some(GroupIn { name: name?, description: description?, parent_id: parent_id?, tags: tags?.map(to_tags) }))().ok_or_default()
}

// ------------------------------------------------------------------ handlers

pub async fn list_hosts(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::host_reader(c)?;
    let ids = c.query_last("ids");
    let mut conn = c.s.db.acquire().await?;
    let rows = match &ids {
        None => sqlx::query(&format!("SELECT {HOST_COLS} FROM za_hosts")).fetch_all(&mut *conn).await?,
        Some(s) => {
            let mut l: Vec<String> = s.split(',').filter(|i| !i.is_empty()).map(String::from).collect();
            if l.is_empty() {
                l.push(String::new());
            }
            sqlx::query(&format!("SELECT {HOST_COLS} FROM za_hosts WHERE id = ANY($1)")).bind(l).fetch_all(&mut *conn).await?
        }
    };
    let hosts: Vec<Host> = rows.iter().map(Host::from_row).collect::<Result<_, _>>()?;
    let tree = match &ids {
        None => load_tree(&mut conn, None).await?,
        Some(_) => load_tree(&mut conn, Some(&hosts.iter().map(|h| h.id.clone()).collect::<Vec<_>>())).await?,
    };
    let out: Vec<Value> = hosts.iter().map(|h| host_out(h, &tree)).collect::<Res<_>>()?;
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn create_host(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let p = validated(parse_host(&body))?;
    if p.group_ids.is_empty() {
        return http(400, "at least one asset group is required — groups are how access is granted");
    }
    let known: Vec<String> = sqlx::query_scalar("SELECT id FROM za_host_groups WHERE id = ANY($1)")
        .bind(&p.group_ids)
        .fetch_all(&c.s.db)
        .await?;
    let known: HashSet<String> = known.into_iter().collect();
    let mut missing: Vec<String> = p.group_ids.iter().filter(|g| !known.contains(*g)).cloned().collect::<HashSet<_>>().into_iter().collect();
    missing.sort();
    if !missing.is_empty() {
        return http(400, format!("unknown asset group(s): {}", py_repr(&json!(missing))));
    }
    let tags = p.tags.clone().unwrap_or_default();
    if !tags.is_empty() {
        require_real_admin(&a, "a host's tags")?;
    }
    let id = new_id();
    let mut tx = c.s.db.begin().await?;
    sqlx::query(
        "INSERT INTO za_hosts (id, zabbix_hostid, name, ip, port, os_type, host_type, gateway_order, enabled, zone_id, is_production) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(&id)
    .bind(&p.zabbix_hostid)
    .bind(&p.name)
    .bind(&p.ip)
    .bind(p.port)
    .bind(&p.os_type)
    .bind(&p.host_type)
    .bind(p.gateway_order)
    .bind(p.enabled)
    .bind(&p.zone_id)
    .bind(p.is_production)
    .execute(&mut *tx)
    .await?;
    audit_tags(&c.s, &a, "host.tags_update", "host", &id, &Tags::new(), &tags).await?;
    for g in &p.group_ids {
        sqlx::query("INSERT INTO za_host_group_members (host_id, group_id) VALUES ($1,$2)").bind(&id).bind(g).execute(&mut *tx).await?;
    }
    insert_tags(&mut tx, "za_host_tags", "host_id", &id, &tags).await?;
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let host = one_host(&mut conn, &id).await?.ok_or(Fail::Unhandled)?;
    audit_ok(&c.s, &a, "host.create", "host", &id, Some(json!({"name": host.name, "ip": host.ip, "tags": tag_map(&tags)}))).await;
    Ok(json_response(201, &host_out_of(&mut conn, &host).await?))
}

pub async fn get_host(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::host_reader(c)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(h) = one_host(&mut conn, id).await? else { return http(404, "host not found") };
    Ok(json_response(200, &host_out_of(&mut conn, &h).await?))
}

pub async fn host_group_members(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    let raw = c.query_last("group_ids").unwrap_or_default();
    let ids: Vec<String> = raw.split(',').map(|g| py_strip(g).to_string()).filter(|g| !g.is_empty()).collect();
    if ids.is_empty() {
        return Ok(json_response(200, &json!({"host_ids": []})));
    }
    let mut conn = c.s.db.acquire().await?;
    let expanded = descendants(&group_parents(&mut conn).await?, &ids);
    let mut ex: Vec<String> = expanded.into_iter().collect();
    ex.sort();
    let rows: Vec<String> = sqlx::query_scalar("SELECT host_id FROM za_host_group_members WHERE group_id = ANY($1)").bind(ex).fetch_all(&mut *conn).await?;
    let set: std::collections::BTreeSet<String> = rows.into_iter().collect();
    Ok(json_response(200, &json!({"host_ids": set})))
}

pub async fn host_tag_members(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    let selectors: Vec<String> = c.query.iter().filter(|(k, _)| k == "selectors").map(|(_, v)| v.clone()).collect();
    let host_id = c.query_last("host_id");
    let mut parsed: Vec<(String, BTreeMap<String, String>)> = vec![];
    let mut invalid: Vec<String> = vec![];
    for raw in &selectors {
        match sr_hosttags::parse_selector(raw) {
            Err(_) => invalid.push(raw.clone()),
            Ok(sel) => {
                let canon = sr_hosttags::canonical_selector(raw).map_err(|_| Fail::Unhandled)?;
                match parsed.iter_mut().find(|(k, _)| *k == canon) {
                    Some(slot) => slot.1 = sel,
                    None => parsed.push((canon, sel)),
                }
            }
        }
    }
    let mut out: Vec<(String, Vec<String>)> = parsed.iter().map(|(k, _)| (k.clone(), vec![])).collect();
    if parsed.is_empty() {
        return Ok(json_response(200, &json!({"selectors": {}, "host_ids": [], "invalid": invalid})));
    }
    let hid = host_id.filter(|h| !h.is_empty());
    let mut conn = c.s.db.acquire().await?;
    let tree = load_tree(&mut conn, hid.as_ref().map(|h| vec![h.clone()]).as_deref()).await?;
    let candidates: Vec<String> = match &hid {
        Some(h) => vec![h.clone()],
        None => {
            let mut s: Vec<String> = tree.members.keys().chain(tree.host_tags.keys()).cloned().collect::<HashSet<_>>().into_iter().collect();
            s.sort();
            s
        }
    };
    let mut union: std::collections::BTreeSet<String> = Default::default();
    for h in &candidates {
        let (eff, _) = tree.effective(h);
        for (i, (_, sel)) in parsed.iter().enumerate() {
            if sr_hosttags::matches(sel, &eff) {
                out[i].1.push(h.clone());
                union.insert(h.clone());
            }
        }
    }
    let sels: Map<String, Value> = out.into_iter().map(|(k, v)| (k, json!(v))).collect();
    Ok(json_response(200, &json!({"selectors": sels, "host_ids": union, "invalid": invalid})))
}

pub async fn host_accounts(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(h) = one_host(&mut conn, id).await? else { return http(404, "host not found") };
    let rows = sqlx::query(
        "SELECT za_credentials.id, za_credentials.name, za_credentials.username FROM za_credentials \
         JOIN za_credential_host_links ON za_credential_host_links.credential_id = za_credentials.id \
         WHERE za_credential_host_links.host_id = $1",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let mut accounts: Vec<(String, String, String)> = vec![];
    for r in rows {
        let cid: String = r.try_get("id")?;
        let name: String = r.try_get("name")?;
        let user: String = r.try_get("username")?;
        let shown = if name.is_empty() { user.clone() } else { name };
        accounts.push((cid, shown, user));
    }
    accounts.sort_by_key(|a| (a.2.to_lowercase(), a.1.to_lowercase()));
    let accts: Vec<Value> = accounts.into_iter().map(|(i, n, u)| json!({"id": i, "name": n, "username": u})).collect();
    Ok(json_response(200, &json!({"host": {"id": h.id, "name": h.name}, "accounts": accts})))
}

pub async fn host_internal(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(h) = one_host(&mut conn, id).await? else { return http(404, "host not found") };
    Ok(json_response(
        200,
        &json!({
            "id": h.id, "name": h.name, "hostname": h.ip, "ip": h.ip, "ip_address": h.ip,
            "port": h.port, "ssh_port": h.port, "os_type": h.os_type, "enabled": h.enabled,
            "zone_id": h.zone_id, "is_production": h.is_production, "zabbix_hostid": h.zabbix_hostid,
        }),
    ))
}

pub async fn check_production(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    let ids: Vec<String> = match &body {
        Body_::Missing => {
            return Err(Fail::Validation(vec![VErr::new("missing", vec![json!("body")], "Field required", Value::Null)]))
        }
        Body_::Raw(s) => return Err(Fail::Validation(vec![list_type(json!(s))])),
        Body_::Json(Value::Array(a)) => {
            let mut errs = vec![];
            let mut out = vec![];
            for (i, v) in a.iter().enumerate() {
                match check_str(v, vec![json!("body"), json!(i)], None, None) {
                    Ok(s) => out.push(s),
                    Err(e) => errs.push(e),
                }
            }
            if !errs.is_empty() {
                return Err(Fail::Validation(errs));
            }
            out
        }
        Body_::Json(v) => return Err(Fail::Validation(vec![list_type(v.clone())])),
    };
    if ids.is_empty() {
        return Ok(json_response(200, &json!({"production_host_ids": []})));
    }
    let rows: Vec<String> = sqlx::query_scalar("SELECT id FROM za_hosts WHERE id = ANY($1) AND is_production IS true").bind(ids).fetch_all(&c.s.db).await?;
    Ok(json_response(200, &json!({"production_host_ids": rows})))
}

fn list_type(input: Value) -> VErr {
    VErr::new("list_type", vec![json!("body")], "Input should be a valid list", input)
}

/// The text of the OSError `asyncio.open_connection` would raise.
/// uvicorn runs on uvloop, whose connect errors carry libuv's plain OS error:
/// "[Errno 111] Connection refused" (not asyncio's "Connect call failed (address)").
async fn connect_like_asyncio(a: std::net::SocketAddr) -> Result<(), String> {
    match tokio::net::TcpStream::connect(a).await {
        Ok(_) => Ok(()),
        Err(e) => {
            let t = e.to_string();
            let t = t.split(" (os error").next().unwrap_or(&t).to_string();
            Err(format!("[Errno {}] {t}", e.raw_os_error().unwrap_or(0)))
        }
    }
}

pub async fn tcp_probe(ip: &str, port: i32) -> Result<(), String> {
    let addrs: Vec<std::net::SocketAddr> = match ip.parse::<std::net::IpAddr>() {
        Ok(a) => vec![std::net::SocketAddr::new(a, port as u16)],
        Err(_) => match tokio::net::lookup_host((ip, port as u16)).await {
            Ok(it) => it.collect(),
            Err(_) => return Err("[Errno -2] Name or service not known".into()),
        },
    };
    if addrs.is_empty() {
        return Err("[Errno -2] Name or service not known".into());
    }
    let mut errs: Vec<String> = vec![];
    for a in addrs {
        match connect_like_asyncio(a).await {
            Ok(()) => return Ok(()),
            Err(e) => errs.push(e),
        }
    }
    if errs.len() == 1 || errs.iter().all(|e| *e == errs[0]) {
        return Err(errs.swap_remove(0));
    }
    Err(format!("Multiple exceptions: {}", errs.join(", ")))
}

pub async fn test_host(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::current_user_id(c)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(h) = one_host(&mut conn, id).await? else { return http(404, "host not found") };
    drop(conn);
    let port = if h.port == 0 { 22 } else { h.port };
    let (reachable, error) = match tokio::time::timeout(Duration::from_secs(5), tcp_probe(&h.ip, port)).await {
        Err(_) => (false, "Connection timed out".to_string()),
        Ok(Ok(())) => (true, String::new()),
        Ok(Err(e)) => (false, e),
    };
    let t = now();
    sqlx::query("UPDATE za_hosts SET is_reachable = $1, last_ping_at = $2 WHERE id = $3").bind(reachable).bind(t).bind(id).execute(&c.s.db).await?;
    Ok(json_response(200, &json!({"host_id": id, "reachable": reachable, "error": error, "tested_at": isoformat(t)})))
}

pub async fn update_host(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let p = validated(parse_host(&body))?;
    let mut tx = c.s.db.begin().await?;
    let Some(host) = one_host(&mut tx, id).await? else { return http(404, "host not found") };
    let current: Vec<String> = sqlx::query_scalar("SELECT group_id FROM za_host_group_members WHERE host_id = $1").bind(id).fetch_all(&mut *tx).await?;
    let cur: HashSet<&String> = current.iter().collect();
    let new: HashSet<&String> = p.group_ids.iter().collect();
    if cur != new {
        require_real_admin(&a, "a host's groups")?;
    }
    if let Some(t) = &p.tags {
        let rows = sqlx::query("SELECT tag_key, tag_value FROM za_host_tags WHERE host_id = $1").bind(id).fetch_all(&mut *tx).await?;
        let mut cur_tags = Tags::new();
        for r in rows {
            cur_tags.insert(r.try_get("tag_key")?, r.try_get("tag_value")?);
        }
        if *t != cur_tags {
            require_real_admin(&a, "a host's tags")?;
        }
    }
    let zabbix = match &p.zabbix_hostid {
        Some(z) => Some(z.clone()),
        None => host.zabbix_hostid.clone(),
    };
    sqlx::query(
        "UPDATE za_hosts SET name=$1, ip=$2, port=$3, os_type=$4, host_type=$5, gateway_order=$6, enabled=$7, \
         zone_id=$8, is_production=$9, zabbix_hostid=$10 WHERE id=$11",
    )
    .bind(&p.name)
    .bind(&p.ip)
    .bind(p.port)
    .bind(&p.os_type)
    .bind(&p.host_type)
    .bind(p.gateway_order)
    .bind(p.enabled)
    .bind(&p.zone_id)
    .bind(p.is_production)
    .bind(&zabbix)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM za_host_group_members WHERE host_id = $1").bind(id).execute(&mut *tx).await?;
    for g in &p.group_ids {
        sqlx::query("INSERT INTO za_host_group_members (host_id, group_id) VALUES ($1,$2)").bind(id).bind(g).execute(&mut *tx).await?;
    }
    if let Some(t) = &p.tags {
        let before = replace_tags(&mut tx, "za_host_tags", "host_id", id, t).await?;
        audit_tags(&c.s, &a, "host.tags_update", "host", id, &before, t).await?;
    }
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let host = one_host(&mut conn, id).await?.ok_or(Fail::Unhandled)?;
    audit_ok(&c.s, &a, "host.update", "host", &host.id, None).await;
    Ok(json_response(200, &host_out_of(&mut conn, &host).await?))
}

pub async fn delete_host(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let mut tx = c.s.db.begin().await?;
    let Some(host) = one_host(&mut tx, id).await? else { return http(404, "host not found") };
    if host.zabbix_hostid.as_deref().is_some_and(|s| !s.is_empty()) {
        return http(409, "Zabbix-synced hosts cannot be deleted from SeyalRun — remove the host in Zabbix and re-sync instead");
    }
    for t in [
        "DELETE FROM za_host_group_members WHERE host_id = $1",
        "DELETE FROM za_host_tags WHERE host_id = $1",
        "DELETE FROM za_credential_host_links WHERE host_id = $1",
        "DELETE FROM za_hosts WHERE id = $1",
    ] {
        sqlx::query(t).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    audit_ok(&c.s, &a, "host.delete", "host", id, None).await;
    Ok(no_content())
}

// ------------------------------------------------------------------ groups

pub async fn list_groups(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::group_reader(c)?;
    let mut conn = c.s.db.acquire().await?;
    let rows = sqlx::query(&format!("SELECT {} FROM za_host_groups", Group::COLS)).fetch_all(&mut *conn).await?;
    let groups: Vec<Group> = rows.iter().map(Group::from_row).collect::<Result<_, _>>()?;
    let mut tags: HashMap<String, Tags> = HashMap::new();
    for r in sqlx::query("SELECT group_id, tag_key, tag_value FROM za_host_group_tags").fetch_all(&mut *conn).await? {
        tags.entry(r.try_get("group_id")?).or_default().insert(r.try_get("tag_key")?, r.try_get("tag_value")?);
    }
    let empty = Tags::new();
    let out: Vec<Value> = groups.iter().map(|g| group_json(g, tags.get(&g.id).unwrap_or(&empty))).collect::<Res<_>>()?;
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn get_group(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::group_reader(c)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(g) = one_group(&mut conn, id).await? else { return http(404, "host group not found") };
    Ok(json_response(200, &group_out(&mut conn, &g).await?))
}

pub async fn create_group(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let p = validated(parse_group_create(&body))?;
    let mut tx = c.s.db.begin().await?;
    let clash = sqlx::query("SELECT id FROM za_host_groups WHERE name = $1").bind(&p.name).fetch_optional(&mut *tx).await?;
    if clash.is_some() {
        return http(409, "host group name already exists");
    }
    let parent = p.parent_id.clone().filter(|s| !s.is_empty());
    if let Some(e) = parent_error(&group_parents(&mut tx).await?, None, parent.as_deref()) {
        return http(400, e);
    }
    let tags = p.tags.clone().unwrap_or_default();
    if !tags.is_empty() {
        require_real_admin(&a, "a host group's tags")?;
    }
    let id = new_id();
    sqlx::query("INSERT INTO za_host_groups (id, name, description, parent_id) VALUES ($1,$2,$3,$4)")
        .bind(&id)
        .bind(&p.name)
        .bind(&p.description)
        .bind(&parent)
        .execute(&mut *tx)
        .await?;
    insert_tags(&mut tx, "za_host_group_tags", "group_id", &id, &tags).await?;
    audit_tags(&c.s, &a, "host_group.tags_update", "host_group", &id, &Tags::new(), &tags).await?;
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let g = one_group(&mut conn, &id).await?.ok_or(Fail::Unhandled)?;
    audit_ok(&c.s, &a, "host_group.create", "host_group", &id, Some(json!({"name": g.name, "parent_id": g.parent_id, "tags": tag_map(&tags)}))).await;
    Ok(json_response(201, &group_out(&mut conn, &g).await?))
}

pub async fn update_group(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    if let Some(e) = model_input_error(&body) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(o)) = &body else { return Err(Fail::Unhandled) };
    let mut f = Fields::new(o);
    let name = f.opt_str_len("name", Some(1), Some(200));
    let description = f.opt_str("description");
    let parent_id = f.opt_str("parent_id");
    let tags = f.opt_tags("tags");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (name, description, parent_id, tags) = (
        name.flatten(),
        description.flatten(),
        parent_id.flatten(),
        tags.flatten().map(to_tags),
    );
    let f = Fields::new(o);
    let (set_parent, set_tags) = (f.is_set("parent_id"), f.is_set("tags"));
    let mut tx = c.s.db.begin().await?;
    let Some(group) = one_group(&mut tx, id).await? else { return http(404, "host group not found") };
    let new_parent = parent_id.clone().filter(|s| !s.is_empty());
    if set_parent && new_parent != group.parent_id {
        require_real_admin(&a, "where a host group sits in the tree")?;
    }
    if set_tags {
        if let Some(t) = &tags {
            let rows = sqlx::query("SELECT tag_key, tag_value FROM za_host_group_tags WHERE group_id = $1").bind(id).fetch_all(&mut *tx).await?;
            let mut cur = Tags::new();
            for r in rows {
                cur.insert(r.try_get("tag_key")?, r.try_get("tag_value")?);
            }
            if *t != cur {
                require_real_admin(&a, "a host group's tags")?;
            }
        }
    }
    let mut new_name = group.name.clone();
    if let Some(n) = &name {
        if *n != group.name {
            let clash = sqlx::query("SELECT id FROM za_host_groups WHERE name = $1 AND id <> $2").bind(n).bind(id).fetch_optional(&mut *tx).await?;
            if clash.is_some() {
                return http(409, "host group name already exists");
            }
            new_name = n.clone();
        }
    }
    let new_desc = match &description {
        Some(d) => d.clone(),
        None => group.description.clone().unwrap_or_default(),
    };
    let desc_changed = description.is_some();
    let old_parent = group.parent_id.clone();
    let mut final_parent = group.parent_id.clone();
    if set_parent {
        if let Some(e) = parent_error(&group_parents(&mut tx).await?, Some(id), new_parent.as_deref()) {
            return http(400, e);
        }
        final_parent = new_parent;
    }
    if new_name != group.name || desc_changed || final_parent != group.parent_id {
        sqlx::query("UPDATE za_host_groups SET name=$1, description=$2, parent_id=$3 WHERE id=$4")
            .bind(&new_name)
            .bind(if desc_changed { Some(new_desc) } else { group.description.clone() })
            .bind(&final_parent)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    if set_tags {
        if let Some(t) = &tags {
            let before = replace_tags(&mut tx, "za_host_group_tags", "group_id", id, t).await?;
            audit_tags(&c.s, &a, "host_group.tags_update", "host_group", id, &before, t).await?;
        }
    }
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let g = one_group(&mut conn, id).await?.ok_or(Fail::Unhandled)?;
    audit_ok(
        &c.s,
        &a,
        "host_group.update",
        "host_group",
        &g.id,
        Some(json!({"name": g.name, "parent_id": g.parent_id, "previous_parent_id": old_parent})),
    )
    .await;
    Ok(json_response(200, &group_out(&mut conn, &g).await?))
}

pub async fn delete_group(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let mut tx = c.s.db.begin().await?;
    let Some(group) = one_group(&mut tx, id).await? else { return http(404, "host group not found") };
    let child: Option<String> = sqlx::query_scalar("SELECT name FROM za_host_groups WHERE parent_id = $1 ORDER BY name LIMIT 1")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    if let Some(first) = child {
        return http(
            409,
            format!("host group '{}' still has child groups (e.g. '{first}') — move or delete them first", group.name),
        );
    }
    for t in [
        "DELETE FROM za_host_group_members WHERE group_id = $1",
        "DELETE FROM za_host_group_tags WHERE group_id = $1",
        "DELETE FROM za_host_groups WHERE id = $1",
    ] {
        sqlx::query(t).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    audit_ok(&c.s, &a, "host_group.delete", "host_group", id, Some(json!({"name": group.name}))).await;
    Ok(no_content())
}

// ------------------------------------------------------------------ Zabbix sync

/// `(x or "").strip()` on a JSON value; anything that is not a string or falsy breaks like Python.
fn or_empty_strip(v: Option<&Value>) -> Res<String> {
    match v {
        None => Ok(String::new()),
        Some(v) if !truthy(v) => Ok(String::new()),
        Some(Value::String(s)) => Ok(py_strip(s).to_string()),
        Some(_) => Err(Fail::Unhandled),
    }
}

async fn resolve_zabbix_creds(c: &Ctx) -> Res<(String, String)> {
    let (mut db_url, mut db_token) = (String::new(), String::new());
    let mut req = c
        .s
        .http
        .get(format!("{}/api/v1/internal/settings/integration", c.s.cfg.identity_service_url))
        .header("X-Service-Token", c.s.token("identity-service"))
        .timeout(Duration::from_secs(4));
    if let Some((k, v)) = c.s.read_header("identity-service")? {
        req = req.header(k, v);
    }
    let r = req.send().await;
    if let Ok(resp) = r {
        if resp.status() == 200 {
            let bytes = resp.bytes().await.map_err(|_| Fail::Unhandled)?;
            let d = pyval::loads(&bytes).map_err(|_| Fail::Unhandled)?;
            let Value::Object(m) = d else { return Err(Fail::Unhandled) };
            db_url = or_empty_strip(m.get("zabbix_api_url"))?;
            db_token = or_empty_strip(m.get("zabbix_api_token"))?;
        }
    }
    let url = if db_url.is_empty() { c.s.cfg.zabbix_api_url.trim().to_string() } else { db_url };
    let tok = if db_token.is_empty() { c.s.cfg.zabbix_api_token.trim().to_string() } else { db_token };
    Ok((url, tok))
}

pub async fn sync_from_zabbix(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let (url, token) = resolve_zabbix_creds(c).await?;
    if url.is_empty() || token.is_empty() {
        return Ok(json_response(
            200,
            &json!({"synced": 0, "skipped": 0, "note": "Zabbix API URL/token not configured (set them in Settings → Integration)"}),
        ));
    }
    let api = format!("{}/api_jsonrpc.php", url.trim_end_matches('/'));
    let resp = c
        .s
        .http
        .post(api)
        .timeout(Duration::from_secs(15))
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({
            "jsonrpc": "2.0", "method": "host.get", "id": 1,
            "params": {
                "output": ["hostid", "host", "name", "status"],
                "selectInterfaces": ["ip", "port", "type", "main"],
                "selectHostGroups": ["groupid", "name"],
            },
        }))
        .send()
        .await
        .map_err(|_| Fail::Unhandled)?;
    if resp.status().is_client_error() || resp.status().is_server_error() || resp.status().is_redirection() {
        return Err(Fail::Unhandled);
    }
    let bytes = resp.bytes().await.map_err(|_| Fail::Unhandled)?;
    let Value::Object(data) = pyval::loads(&bytes).map_err(|_| Fail::Unhandled)? else {
        return Err(Fail::Unhandled);
    };
    if let Some(err) = data.get("error") {
        let Value::Object(e) = err else { return Err(Fail::Unhandled) };
        let shown = match e.get("data") {
            Some(Value::String(s)) => s.clone(),
            Some(v) => py_repr(v),
            None => py_repr(err),
        };
        return http(502, format!("Zabbix API error: {shown}"));
    }
    let list: Vec<Value> = match data.get("result") {
        None => vec![],
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Object(m)) if m.is_empty() => vec![],
        Some(Value::String(s)) if s.is_empty() => vec![],
        Some(_) => return Err(Fail::Unhandled),
    };
    let (mut synced, mut skipped) = (0i64, 0i64);
    let ts = now();
    let mut tx = c.s.db.begin().await?;
    for zh in &list {
        let Value::Object(zh) = zh else { return Err(Fail::Unhandled) };
        if zh.get("status") != Some(&json!("0")) {
            skipped += 1;
            continue;
        }
        let empty = vec![];
        let ifaces: &Vec<Value> = match zh.get("interfaces") {
            None => &empty,
            Some(Value::Array(a)) => a,
            Some(_) => return Err(Fail::Unhandled),
        };
        let is = |i: &Value, k: &str, v: &str| i.get(k) == Some(&json!(v));
        let primary = ifaces
            .iter()
            .find(|i| is(i, "main", "1") && is(i, "type", "1"))
            .or_else(|| ifaces.iter().find(|i| is(i, "main", "1")))
            .or_else(|| ifaces.first());
        let ip = match primary {
            Some(p) => match p.get("ip") {
                Some(v) if truthy(v) => match v {
                    Value::String(s) => s.clone(),
                    _ => return Err(Fail::Unhandled),
                },
                _ => String::new(),
            },
            None => String::new(),
        };
        if ip.is_empty() {
            skipped += 1;
            continue;
        }
        let hostid = match zh.get("hostid") {
            Some(Value::String(s)) => s.clone(),
            _ => return Err(Fail::Unhandled),
        };
        let name = match zh.get("name") {
            Some(v) if truthy(v) => match v {
                Value::String(s) => s.clone(),
                _ => return Err(Fail::Unhandled),
            },
            _ => match zh.get("host") {
                Some(Value::String(s)) => s.clone(),
                _ => return Err(Fail::Unhandled),
            },
        };
        let existing: Option<String> = sqlx::query_scalar("SELECT id FROM za_hosts WHERE zabbix_hostid = $1").bind(&hostid).fetch_optional(&mut *tx).await?;
        let host_id = match existing {
            Some(id) => {
                sqlx::query("UPDATE za_hosts SET name=$1, ip=$2, last_synced_at=$3 WHERE id=$4").bind(&name).bind(&ip).bind(ts).bind(&id).execute(&mut *tx).await?;
                id
            }
            None => {
                let id = new_id();
                sqlx::query(
                    "INSERT INTO za_hosts (id, zabbix_hostid, name, ip, port, os_type, host_type, gateway_order, enabled, is_production, last_synced_at) \
                     VALUES ($1,$2,$3,$4,22,'linux','server',0,true,false,$5)",
                )
                .bind(&id)
                .bind(&hostid)
                .bind(&name)
                .bind(&ip)
                .bind(ts)
                .execute(&mut *tx)
                .await?;
                id
            }
        };
        let groups: Vec<Value> = match zh.get("hostgroups").filter(|v| truthy(v)).or_else(|| zh.get("groups").filter(|v| truthy(v))) {
            None => vec![],
            Some(Value::Array(a)) => a.clone(),
            Some(_) => return Err(Fail::Unhandled),
        };
        for zg in &groups {
            let gname = match zg.get("name") {
                Some(Value::String(s)) => s.clone(),
                _ => return Err(Fail::Unhandled),
            };
            let gid: Option<String> = sqlx::query_scalar("SELECT id FROM za_host_groups WHERE name = $1").bind(&gname).fetch_optional(&mut *tx).await?;
            let gid = match gid {
                Some(g) => g,
                None => {
                    let g = new_id();
                    sqlx::query("INSERT INTO za_host_groups (id, name, description) VALUES ($1,$2,'')").bind(&g).bind(&gname).execute(&mut *tx).await?;
                    g
                }
            };
            let link = sqlx::query("SELECT host_id FROM za_host_group_members WHERE host_id=$1 AND group_id=$2").bind(&host_id).bind(&gid).fetch_optional(&mut *tx).await?;
            if link.is_none() {
                sqlx::query("INSERT INTO za_host_group_members (host_id, group_id) VALUES ($1,$2)").bind(&host_id).bind(&gid).execute(&mut *tx).await?;
            }
        }
        synced += 1;
    }
    tx.commit().await?;
    let _ = (iso_z, body_loc);
    Ok(json_response(200, &json!({"synced": synced, "skipped": skipped})))
}
