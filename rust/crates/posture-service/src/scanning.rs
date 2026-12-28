//! Findings on the database (app/scanning.py): scanner registry, result import, the
//! native-match queue and EPSS/KEV re-scoring. The decisions live in findings_core.
//!
//! Contract used by other modules (keep these signatures): enqueue_native, active_snapshot, spawn.
//!
//! Differences from Python that do not show on the wire or in the database: an import's
//! records are kept in memory between parse and apply instead of a JSONL spool file (the
//! spool is a lossless JSON round trip of the same records).

#![allow(dead_code)]

#[path = "scan_multipart.rs"]
pub mod multipart;

use crate::db::{row_map, Dbx};
use crate::fapi::{http, Fail, Res};
use crate::findings_core::{self as fc, Enrichment, Finding, FindingEvent, HostIndex, InvHost};
use crate::pluginbase::{HostRef, ScanRecord};
use crate::pyval::{py_str, truthy};
use crate::scanners::{self, native, Scanner};
use crate::state::{now_utc, S};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const BATCH: usize = 1000;
pub const IN_CHUNK: usize = 500;
pub const PKG_CHUNK: usize = 200;

/// One writer at a time for findings (Python: `WRITE_LOCK`).
pub static WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn now() -> DateTime<Utc> {
    now_utc()
}

/// `scanning.registry()`.
pub fn registry() -> &'static scanners::Registry {
    scanners::registry()
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

// ── feed snapshot used for matching and scoring ──────────────────────────────

/// The active feed snapshot row, if any.
pub async fn active_snapshot(conn: &mut PgConnection) -> Res<Option<Map<String, Value>>> {
    let r = sqlx::query("SELECT * FROM posture_feed_snapshots WHERE active IS true LIMIT 1").fetch_optional(conn).await.db()?;
    Ok(r.map(|r| row_map(&r)))
}

/// EPSS/KEV come from the active snapshot; before any activation, from the most recently
/// imported ready one.
pub async fn scoring_snapshot_id(conn: &mut PgConnection) -> Res<Option<String>> {
    if let Some(s) = active_snapshot(&mut *conn).await? {
        return Ok(crate::db::so(&s, "id"));
    }
    sqlx::query_scalar("SELECT id FROM posture_feed_snapshots WHERE status='ready' ORDER BY imported_at DESC LIMIT 1")
        .fetch_optional(conn)
        .await
        .db()
}

pub async fn enrichment_for(conn: &mut PgConnection, snapshot_id: Option<&str>, cves: &[String]) -> Res<HashMap<String, Enrichment>> {
    let mut out: HashMap<String, Enrichment> = HashMap::new();
    let Some(sid) = snapshot_id.filter(|s| !s.is_empty()) else { return Ok(out) };
    if cves.is_empty() {
        return Ok(out);
    }
    let mut all: Vec<String> = cves.iter().cloned().collect::<HashSet<_>>().into_iter().collect();
    all.sort();
    for chunk in all.chunks(IN_CHUNK) {
        let rows = sqlx::query("SELECT cve_id, score, percentile FROM posture_feed_epss WHERE snapshot_id=$1 AND cve_id = ANY($2)")
            .bind(sid)
            .bind(chunk)
            .fetch_all(&mut *conn)
            .await
            .db()?;
        for r in rows {
            let cve: String = r.try_get("cve_id").unwrap_or_default();
            out.insert(cve, (r.try_get::<Option<f64>, _>("score").ok().flatten(), r.try_get::<Option<f64>, _>("percentile").ok().flatten(), false));
        }
        let kev: Vec<String> = sqlx::query_scalar("SELECT cve_id FROM posture_feed_kev WHERE snapshot_id=$1 AND cve_id = ANY($2)")
            .bind(sid)
            .bind(chunk)
            .fetch_all(&mut *conn)
            .await
            .db()?;
        for cve in kev {
            let (e, p, _) = out.get(&cve).copied().unwrap_or((None, None, false));
            out.insert(cve, (e, p, true));
        }
    }
    Ok(out)
}

// ── posture_findings rows ────────────────────────────────────────────────────

pub const FINDING_COLS: &str = "id, host_id, cve_id, package, installed_version, fixed_version, severity, cvss, epss, epss_percentile, kev, risk_score, sources, summary, \"references\", first_seen, last_seen, status, status_reason, fixed_at";

fn strs(v: Option<Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().map(|x| match x {
            Value::String(s) => s.clone(),
            other => py_str(other),
        }).collect(),
        _ => vec![],
    }
}

pub fn finding_of(r: &PgRow) -> Finding {
    let ts = |k: &str| r.try_get::<Option<DateTime<Utc>>, _>(k).ok().flatten();
    let st = |k: &str| r.try_get::<Option<String>, _>(k).ok().flatten();
    let f = |k: &str| r.try_get::<Option<f64>, _>(k).ok().flatten();
    Finding {
        id: st("id").unwrap_or_default(),
        host_id: st("host_id").unwrap_or_default(),
        cve_id: st("cve_id").unwrap_or_default(),
        package: st("package").unwrap_or_default(),
        installed_version: st("installed_version").unwrap_or_default(),
        fixed_version: st("fixed_version"),
        severity: st("severity").unwrap_or_default(),
        cvss: f("cvss"),
        epss: f("epss"),
        epss_percentile: f("epss_percentile"),
        kev: r.try_get::<Option<bool>, _>("kev").ok().flatten().unwrap_or(false),
        risk_score: r.try_get::<Option<i32>, _>("risk_score").ok().flatten().unwrap_or(0) as i64,
        sources: strs(r.try_get::<Option<Value>, _>("sources").ok().flatten()),
        summary: st("summary"),
        references: strs(r.try_get::<Option<Value>, _>("references").ok().flatten()),
        first_seen: ts("first_seen").unwrap_or_else(now),
        last_seen: ts("last_seen").unwrap_or_else(now),
        status: st("status").unwrap_or_default(),
        status_reason: st("status_reason"),
        fixed_at: ts("fixed_at"),
    }
}

fn jstrs(v: &[String]) -> String {
    crate::pyval::dumps_db(&json!(v))
}

async fn insert_findings(conn: &mut PgConnection, rows: &[Finding], ts: DateTime<Utc>) -> Res<()> {
    for r in rows {
        sqlx::query(
            "INSERT INTO posture_findings (id, host_id, cve_id, package, installed_version, fixed_version, severity, cvss, epss, epss_percentile, kev, risk_score, sources, summary, \"references\", first_seen, last_seen, status, status_reason, fixed_at, updated_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::text::json,$14,$15::text::json,$16,$17,$18,$19,$20,$21)",
        )
        .bind(&r.id)
        .bind(&r.host_id)
        .bind(&r.cve_id)
        .bind(&r.package)
        .bind(&r.installed_version)
        .bind(&r.fixed_version)
        .bind(&r.severity)
        .bind(r.cvss)
        .bind(r.epss)
        .bind(r.epss_percentile)
        .bind(r.kev)
        .bind(r.risk_score as i32)
        .bind(jstrs(&r.sources))
        .bind(&r.summary)
        .bind(jstrs(&r.references))
        .bind(r.first_seen)
        .bind(r.last_seen)
        .bind(&r.status)
        .bind(&r.status_reason)
        .bind(r.fixed_at)
        .bind(ts)
        .execute(&mut *conn)
        .await
        .db()?;
    }
    Ok(())
}

async fn update_findings(conn: &mut PgConnection, rows: &[Finding], ts: DateTime<Utc>) -> Res<()> {
    for r in rows {
        sqlx::query(
            "UPDATE posture_findings SET cve_id=$2, package=$3, installed_version=$4, fixed_version=$5, severity=$6, cvss=$7, epss=$8, epss_percentile=$9, kev=$10, risk_score=$11, \
             sources=$12::text::json, summary=$13, \"references\"=$14::text::json, last_seen=$15, status=$16, status_reason=$17, fixed_at=$18, updated_at=$19 WHERE id=$1",
        )
        .bind(&r.id)
        .bind(&r.cve_id)
        .bind(&r.package)
        .bind(&r.installed_version)
        .bind(&r.fixed_version)
        .bind(&r.severity)
        .bind(r.cvss)
        .bind(r.epss)
        .bind(r.epss_percentile)
        .bind(r.kev)
        .bind(r.risk_score as i32)
        .bind(jstrs(&r.sources))
        .bind(&r.summary)
        .bind(jstrs(&r.references))
        .bind(r.last_seen)
        .bind(&r.status)
        .bind(&r.status_reason)
        .bind(r.fixed_at)
        .bind(ts)
        .execute(&mut *conn)
        .await
        .db()?;
    }
    Ok(())
}

pub async fn add_events(conn: &mut PgConnection, events: &[FindingEvent]) -> Res<()> {
    for e in events {
        sqlx::query("INSERT INTO posture_finding_events (finding_id, at, event, \"by\", details) VALUES ($1,$2,$3,$4,$5::text::json)")
            .bind(&e.finding_id)
            .bind(e.at)
            .bind(&e.event)
            .bind(&e.by)
            .bind(crate::pyval::dumps_db(&e.details))
            .execute(&mut *conn)
            .await
            .db()?;
    }
    Ok(())
}

// ── per-host package context ─────────────────────────────────────────────────

pub async fn host_packages(conn: &mut PgConnection, host_id: &str) -> Res<(Option<Map<String, Value>>, Vec<native::Installed>)> {
    let host = sqlx::query("SELECT * FROM posture_hosts WHERE host_id=$1").bind(host_id).fetch_optional(&mut *conn).await.db()?.map(|r| row_map(&r));
    let rows = sqlx::query("SELECT name, version, source, source_version FROM posture_installed_packages WHERE host_id=$1")
        .bind(host_id)
        .fetch_all(&mut *conn)
        .await
        .db()?;
    let installed = rows
        .iter()
        .map(|r| native::Installed {
            name: r.try_get::<Option<String>, _>("name").ok().flatten().unwrap_or_default(),
            version: r.try_get::<Option<String>, _>("version").ok().flatten().unwrap_or_default(),
            source: r.try_get::<Option<String>, _>("source").ok().flatten().unwrap_or_default(),
            source_version: r.try_get::<Option<String>, _>("source_version").ok().flatten().unwrap_or_default(),
        })
        .collect();
    Ok((host, installed))
}

fn hs(h: &Map<String, Value>, k: &str) -> String {
    crate::db::s(h, k)
}

/// Package name -> the name findings are keyed by on this host (None = identity).
pub fn canonicaliser(host: Option<&Map<String, Value>>, installed: &[native::Installed]) -> Option<HashMap<String, String>> {
    let h = host?;
    if native::scheme_for(&hs(h, "distro_family"), &hs(h, "pkg_manager")) == Some("deb") {
        return Some(native::binary_to_source(installed));
    }
    None
}

/// `findings_core.apply_records` with the database store.
#[allow(clippy::too_many_arguments)]
pub async fn apply_records(
    conn: &mut PgConnection,
    snapshot_id: Option<&str>,
    host_id: &str,
    records: &[ScanRecord],
    scanner: &str,
    t: DateTime<Utc>,
    canon: Option<&HashMap<String, String>>,
    actor: &str,
) -> Res<(usize, usize, HashSet<(String, String)>)> {
    let f = |p: &str| -> String {
        match canon {
            Some(m) => m.get(p).cloned().unwrap_or_else(|| p.to_string()),
            None => p.to_string(),
        }
    };
    let incoming = fc::prepare_incoming(records.iter(), &f);
    if incoming.is_empty() {
        return Ok((0, 0, HashSet::new()));
    }
    let cves = fc::incoming_cves(&incoming);
    let mut existing = vec![];
    for chunk in cves.chunks(IN_CHUNK) {
        let rows = sqlx::query(&format!("SELECT {FINDING_COLS} FROM posture_findings WHERE host_id=$1 AND cve_id = ANY($2)"))
            .bind(host_id)
            .bind(chunk)
            .fetch_all(&mut *conn)
            .await
            .db()?;
        existing.extend(rows.iter().map(finding_of));
    }
    let enrich = enrichment_for(&mut *conn, snapshot_id, &cves).await?;
    let mut new_id = || uuid::Uuid::new_v4().to_string();
    let a = fc::apply_incoming(host_id, &incoming, existing, &enrich, scanner, t, actor, &mut new_id);
    if !a.new_rows.is_empty() {
        insert_findings(&mut *conn, &a.new_rows, now()).await?;
    }
    if !a.updates.is_empty() {
        update_findings(&mut *conn, &a.updates, now()).await?;
    }
    if !a.events.is_empty() {
        add_events(&mut *conn, &a.events).await?;
    }
    Ok((a.created, a.updated, a.seen))
}

// ── import ───────────────────────────────────────────────────────────────────

pub enum SpoolErr {
    /// `ScanParseError`: the message shown to the admin (HTTP 400).
    Parse(String),
    /// An exception `spool_records` lets through: `"Type: message"` (HTTP 500).
    Unhandled(String),
}

/// Blocking: parse the upload fully. `spool_records`.
pub fn spool_records(scanner: &dyn Scanner, src: &Path, max_records: i64) -> Result<Vec<ScanRecord>, SpoolErr> {
    let mut out = vec![];
    for item in scanner.parse(src) {
        match item {
            Ok(rec) => {
                if out.len() as i64 + 1 > max_records {
                    return Err(SpoolErr::Parse(format!("more than {max_records} findings in one file (POSTURE_SCAN_MAX_RECORDS)")));
                }
                out.push(rec);
            }
            Err(e) => {
                return Err(match e.as_spool_error(scanner.name()) {
                    Ok(p) => SpoolErr::Parse(p.0),
                    Err(u) => SpoolErr::Unhandled(u),
                })
            }
        }
    }
    Ok(out)
}

pub async fn host_index(s: &S) -> Res<HostIndex> {
    let inventory = crate::clients::inventory_hosts(s).await?;
    let names: Vec<(String, String)> = sqlx::query("SELECT host_id, hostname FROM posture_hosts")
        .fetch_all(&s.db)
        .await
        .db()?
        .iter()
        .map(|r| (r.try_get::<Option<String>, _>("host_id").ok().flatten().unwrap_or_default(), r.try_get::<Option<String>, _>("hostname").ok().flatten().unwrap_or_default()))
        .collect();
    let inv: Vec<InvHost> = inventory
        .iter()
        .map(|h| {
            let g = |k: &str| h.get(k).filter(|v| truthy(v)).map(py_str);
            InvHost { id: g("id").unwrap_or_default(), name: g("name"), ip: g("ip") }
        })
        .collect();
    Ok(HostIndex::new(&inv, &names))
}

struct Ctx<'a> {
    snapshot_id: Option<&'a str>,
    cache: HashMap<String, Option<HashMap<String, String>>>,
}

async fn assign_records(conn: &mut PgConnection, cx: &mut Ctx<'_>, host_id: &str, records: &[ScanRecord], scanner: &str, actor: &str) -> Res<(usize, usize)> {
    if !cx.cache.contains_key(host_id) {
        let (host, installed) = host_packages(&mut *conn, host_id).await?;
        cx.cache.insert(host_id.to_string(), canonicaliser(host.as_ref(), &installed));
    }
    let canon = cx.cache.get(host_id).cloned().flatten();
    let (c, u, _) = apply_records(conn, cx.snapshot_id, host_id, records, scanner, now(), canon.as_ref(), actor).await?;
    Ok((c, u))
}

struct Group {
    id: String,
    cves: HashSet<String>,
}

#[allow(clippy::too_many_arguments)]
async fn queue_unmatched(
    conn: &mut PgConnection,
    scan_id: &str,
    scanner: &str,
    r: &HostRef,
    records: &[ScanRecord],
    groups: &mut Vec<((String, String, String, String), Group)>,
) -> Res<()> {
    let key = r.key();
    let gi = match groups.iter().position(|(k, _)| *k == key) {
        Some(i) => i,
        None => {
            let id = uuid::Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO posture_unmatched (id, scan_id, scanner, reported_host, reported_ip, reported_ref, cve_count, received_at, status) \
                 VALUES ($1,$2,$3,$4,$5,$6::text::json,0,$7,'pending')",
            )
            .bind(&id)
            .bind(scan_id)
            .bind(scanner)
            .bind(fc::reported_host_label(r))
            .bind(Some(r.ip.clone()).filter(|x| !x.is_empty()))
            .bind(crate::pyval::dumps_db(&r.to_json()))
            .bind(now())
            .execute(&mut *conn)
            .await
            .db()?;
            groups.push((key, Group { id, cves: HashSet::new() }));
            groups.len() - 1
        }
    };
    let gid = groups[gi].1.id.clone();
    for rec in records {
        groups[gi].1.cves.insert(rec.cve_id.clone());
        sqlx::query(
            "INSERT INTO posture_unmatched_items (unmatched_id, cve_id, package, installed_version, fixed_version, severity, cvss, summary, \"references\") \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::text::json)",
        )
        .bind(&gid)
        .bind(clip(&rec.cve_id, 64))
        .bind(clip(&rec.package, 255))
        .bind(clip(&rec.installed_version, 255))
        .bind(rec.fixed_version.clone().filter(|f| !f.is_empty()))
        .bind(clip(&rec.severity, 32))
        .bind(rec.cvss)
        .bind(&rec.summary)
        .bind(jstrs(&crate::refs::safe_urls(rec.references.iter().map(|x| Some(x.as_str())))))
        .execute(&mut *conn)
        .await
        .db()?;
    }
    Ok(())
}

/// Apply parsed records in batches: correlate each record's host, upsert findings, queue
/// what does not correlate. Returns `{"findings_created", "findings_updated", "unmatched"}`.
pub async fn apply_import(s: &S, scan_id: &str, scanner_name: &str, records: Vec<ScanRecord>, override_host: Option<&str>, actor: &str) -> Res<(usize, usize, usize)> {
    let index = match override_host {
        Some(_) => None,
        None => Some(host_index(s).await?),
    };
    let (mut created, mut updated) = (0usize, 0usize);
    let mut groups: Vec<((String, String, String, String), Group)> = vec![];
    let snapshot_id = {
        let mut conn = s.db.acquire().await.db()?;
        scoring_snapshot_id(&mut conn).await?
    };
    let mut cx = Ctx { snapshot_id: snapshot_id.as_deref(), cache: HashMap::new() };
    for batch in records.chunks(BATCH) {
        let mut per_host: Vec<(String, Vec<ScanRecord>)> = vec![];
        let mut orphans: Vec<((String, String, String, String), HostRef, Vec<ScanRecord>)> = vec![];
        for rec in batch {
            let hid = match override_host {
                Some(h) => Some(h.to_string()),
                None => index.as_ref().and_then(|ix| ix.resolve(&rec.host)),
            };
            match hid {
                Some(h) => match per_host.iter_mut().find(|(k, _)| *k == h) {
                    Some((_, v)) => v.push(rec.clone()),
                    None => per_host.push((h, vec![rec.clone()])),
                },
                None => {
                    let k = rec.host.key();
                    match orphans.iter_mut().find(|(kk, _, _)| *kk == k) {
                        Some((_, _, v)) => v.push(rec.clone()),
                        None => orphans.push((k, rec.host.clone(), vec![rec.clone()])),
                    }
                }
            }
        }
        let _g = WRITE_LOCK.lock().await;
        let mut tx = s.db.begin().await.db()?;
        for (hid, recs) in &per_host {
            let (c, u) = assign_records(&mut tx, &mut cx, hid, recs, scanner_name, actor).await?;
            created += c;
            updated += u;
        }
        for (_, r, recs) in &orphans {
            queue_unmatched(&mut tx, scan_id, scanner_name, r, recs, &mut groups).await?;
        }
        tx.commit().await.db()?;
    }
    if !groups.is_empty() {
        let mut tx = s.db.begin().await.db()?;
        for (_, g) in &groups {
            sqlx::query("UPDATE posture_unmatched SET cve_count=$1 WHERE id=$2").bind(g.cves.len() as i32).bind(&g.id).execute(&mut *tx).await.db()?;
        }
        tx.commit().await.db()?;
    }
    Ok((created, updated, groups.len()))
}

/// Turn a queued result into findings on `host_id`. Returns findings created.
pub async fn assign_unmatched(s: &S, unmatched_id: &str, host_id: &str, user_id: &str, username: &str) -> Res<usize> {
    let _g = WRITE_LOCK.lock().await;
    let mut tx = s.db.begin().await.db()?;
    let u = sqlx::query("SELECT * FROM posture_unmatched WHERE id=$1").bind(unmatched_id).fetch_optional(&mut *tx).await.db()?.map(|r| row_map(&r));
    let Some(u) = u else { return Err(Fail::Unhandled) };
    let snapshot_id = scoring_snapshot_id(&mut tx).await?;
    let scanner = crate::db::s(&u, "scanner");
    let mut created = 0usize;
    let mut cx = Ctx { snapshot_id: snapshot_id.as_deref(), cache: HashMap::new() };
    let mut last_id: i64 = 0;
    let actor = if username.is_empty() { user_id } else { username };
    loop {
        let items = sqlx::query("SELECT * FROM posture_unmatched_items WHERE unmatched_id=$1 AND id > $2 ORDER BY id LIMIT $3")
            .bind(unmatched_id)
            .bind(last_id)
            .bind(BATCH as i64)
            .fetch_all(&mut *tx)
            .await
            .db()?;
        if items.is_empty() {
            break;
        }
        last_id = items.last().and_then(|r| r.try_get::<i64, _>("id").ok()).unwrap_or(last_id);
        let recs: Vec<ScanRecord> = items
            .iter()
            .map(|i| {
                let st = |k: &str| i.try_get::<Option<String>, _>(k).ok().flatten();
                ScanRecord {
                    host: HostRef { host_id: host_id.to_string(), ..HostRef::default() },
                    cve_id: st("cve_id").unwrap_or_default(),
                    package: st("package").unwrap_or_default(),
                    installed_version: st("installed_version").unwrap_or_default(),
                    fixed_version: st("fixed_version"),
                    severity: st("severity").unwrap_or_default(),
                    cvss: i.try_get::<Option<f64>, _>("cvss").ok().flatten(),
                    summary: st("summary"),
                    references: strs(i.try_get::<Option<Value>, _>("references").ok().flatten()),
                }
            })
            .collect();
        let (c, _) = assign_records(&mut tx, &mut cx, host_id, &recs, &scanner, actor).await?;
        created += c;
    }
    sqlx::query("UPDATE posture_unmatched SET status='assigned', assigned_host_id=$1, assigned_at=$2, assigned_by=$3 WHERE id=$4")
        .bind(host_id)
        .bind(now())
        .bind(user_id)
        .bind(unmatched_id)
        .execute(&mut *tx)
        .await
        .db()?;
    tx.commit().await.db()?;
    Ok(created)
}

// ── scans table ──────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub async fn start_scan(s: &S, scanner: &str, kind: &str, host_id: Option<&str>, filename: &str, sha256: &str, user_id: Option<&str>, username: &str) -> Res<String> {
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO posture_scans (id, scanner, kind, host_id, filename, sha256, started_at, finished_at, status, error, findings_created, findings_updated, findings_fixed, unmatched, requested_by, requested_by_name) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,NULL,'running',NULL,0,0,0,0,$8,$9)",
    )
    .bind(&id)
    .bind(scanner)
    .bind(kind)
    .bind(host_id)
    .bind(clip(filename, 255))
    .bind(sha256)
    .bind(now())
    .bind(user_id)
    .bind(clip(username, 200))
    .execute(&s.db)
    .await
    .db()?;
    Ok(id)
}

pub async fn finish_scan(s: &S, scan_id: &str, status: &str, error: Option<&str>, counts: &[(&str, i64)]) -> Res<()> {
    let mut sets = vec!["status=$1".to_string(), "error=$2".to_string(), "finished_at=$3".to_string()];
    for (i, (k, _)) in counts.iter().enumerate() {
        sets.push(format!("{k}=${}", i + 5));
    }
    let sql = format!("UPDATE posture_scans SET {} WHERE id=$4", sets.join(", "));
    let mut q = sqlx::query(&sql).bind(status).bind(error.filter(|e| !e.is_empty()).map(|e| clip(e, 2000))).bind(now()).bind(scan_id);
    for (_, v) in counts {
        q = q.bind(*v as i32);
    }
    q.execute(&s.db).await.db()?;
    Ok(())
}

/// scanner -> (started_at of its last run, that run's status).
pub async fn last_runs(s: &S) -> Res<HashMap<String, (Value, Value)>> {
    let rows = sqlx::query(
        "SELECT p.scanner, p.started_at, p.status FROM posture_scans p JOIN (SELECT scanner, max(started_at) AS at FROM posture_scans GROUP BY scanner) sub \
         ON sub.scanner = p.scanner AND sub.at = p.started_at",
    )
    .fetch_all(&s.db)
    .await
    .db()?;
    let mut out = HashMap::new();
    for r in rows.iter().map(row_map) {
        out.insert(crate::db::s(&r, "scanner"), (r.get("started_at").cloned().unwrap_or(Value::Null), r.get("status").cloned().unwrap_or(Value::Null)));
    }
    Ok(out)
}

// ── native matching ──────────────────────────────────────────────────────────

#[derive(Default)]
struct NativeQueue {
    order: VecDeque<String>,
    info: HashMap<String, (Option<String>, String)>,
    running: bool,
}

fn queue() -> &'static Mutex<NativeQueue> {
    static Q: OnceLock<Mutex<NativeQueue>> = OnceLock::new();
    Q.get_or_init(Default::default)
}

/// `scanning.enqueue_native`: queue a native match of these hosts (deduplicated). Returns how many were added.
pub fn enqueue_native(s: &S, host_ids: Vec<String>, requested_by: Option<&str>, requested_by_name: &str) -> usize {
    let mut added = 0;
    let start = {
        let mut q = queue().lock().unwrap_or_else(|e| e.into_inner());
        for h in host_ids {
            if !q.info.contains_key(&h) {
                q.info.insert(h.clone(), (requested_by.map(String::from), requested_by_name.to_string()));
                q.order.push_back(h);
                added += 1;
            }
        }
        if !q.order.is_empty() && !q.running {
            q.running = true;
            true
        } else {
            false
        }
    };
    if start {
        let s = s.clone();
        tokio::spawn(async move { native_worker(s).await });
    }
    added
}

async fn native_worker(s: S) {
    loop {
        let next = {
            let mut q = queue().lock().unwrap_or_else(|e| e.into_inner());
            match q.order.pop_front() {
                Some(h) => {
                    let info = q.info.remove(&h).unwrap_or((None, String::new()));
                    Some((h, info))
                }
                None => {
                    q.running = false;
                    None
                }
            }
        };
        let Some((h, (by, name))) = next else { return };
        let s2 = s.clone();
        let r = tokio::spawn(async move { run_native(&s2, &h, by.as_deref(), &name).await }).await;
        if !matches!(r, Ok(Ok(_))) {
            tracing::error!(target: "app.scanning", "native match of a host failed");
        }
    }
}

fn osv_of(r: &PgRow) -> native::OsvRow {
    let st = |k: &str| r.try_get::<Option<String>, _>(k).ok().flatten();
    native::OsvRow {
        vuln_id: st("vuln_id").unwrap_or_default(),
        cve_id: st("cve_id"),
        ecosystem: st("ecosystem"),
        package: st("package"),
        range_type: st("range_type"),
        introduced: st("introduced"),
        fixed: st("fixed"),
        last_affected: st("last_affected"),
        severity: st("severity"),
        cvss: r.try_get::<Option<f64>, _>("cvss").ok().flatten(),
        summary: st("summary"),
    }
}

fn oval_of(r: &PgRow) -> native::OvalRow {
    let st = |k: &str| r.try_get::<Option<String>, _>(k).ok().flatten();
    native::OvalRow {
        definition_id: st("definition_id").unwrap_or_default(),
        cve_id: st("cve_id"),
        platform: st("platform"),
        package: st("package"),
        fixed_version: st("fixed_version"),
        severity: st("severity"),
        cvss: r.try_get::<Option<f64>, _>("cvss").ok().flatten(),
        summary: st("summary"),
    }
}

fn like_any(col: &str, first: usize, n: usize) -> String {
    (0..n).map(|i| format!("{col} LIKE ${}", first + i)).collect::<Vec<_>>().join(" OR ")
}

async fn feed_rows(conn: &mut PgConnection, snapshot_id: &str, names: &[String], h: &native::NativeHost) -> Res<(Vec<native::OsvRow>, Vec<native::OvalRow>)> {
    let pats = native::osv_like_patterns(&h.distro_id, &h.distro_family, &h.distro_version);
    let oval_pat = native::oval_like_pattern(&h.distro_id, &h.distro_family, &h.distro_version);
    let mut osv = vec![];
    let mut oval = vec![];
    if !pats.is_empty() {
        let sql = format!(
            "SELECT vuln_id, cve_id, ecosystem, package, range_type, introduced, fixed, last_affected, severity, cvss, summary FROM posture_feed_osv \
             WHERE snapshot_id=$1 AND package = ANY($2) AND ({})",
            like_any("ecosystem", 3, pats.len())
        );
        let mut q = sqlx::query(&sql).bind(snapshot_id).bind(names);
        for p in &pats {
            q = q.bind(p);
        }
        osv = q.fetch_all(&mut *conn).await.db()?.iter().map(osv_of).collect();
    }
    if let Some(p) = oval_pat {
        let rows = sqlx::query(
            "SELECT definition_id, cve_id, platform, package, fixed_version, severity, cvss, summary FROM posture_feed_oval \
             WHERE snapshot_id=$1 AND package = ANY($2) AND platform LIKE $3",
        )
        .bind(snapshot_id)
        .bind(names)
        .bind(&p)
        .fetch_all(&mut *conn)
        .await
        .db()?;
        oval = rows.iter().map(oval_of).collect();
    }
    Ok((osv, oval))
}

async fn covered(conn: &mut PgConnection, snapshot_id: &str, h: &native::NativeHost) -> Res<bool> {
    let (did, fam, ver) = (&h.distro_id, &h.distro_family, &h.distro_version);
    for p in native::osv_like_patterns(did, fam, ver) {
        let ecos: Vec<Option<String>> = sqlx::query_scalar("SELECT DISTINCT ecosystem FROM posture_feed_osv WHERE snapshot_id=$1 AND ecosystem LIKE $2 LIMIT 50")
            .bind(snapshot_id)
            .bind(&p)
            .fetch_all(&mut *conn)
            .await
            .db()?;
        if ecos.iter().any(|e| native::ecosystem_matches(e.as_deref().unwrap_or(""), did, fam, ver)) {
            return Ok(true);
        }
    }
    if let Some(p) = native::oval_like_pattern(did, fam, ver) {
        let plats: Vec<Option<String>> = sqlx::query_scalar("SELECT DISTINCT platform FROM posture_feed_oval WHERE snapshot_id=$1 AND platform LIKE $2 LIMIT 50")
            .bind(snapshot_id)
            .bind(&p)
            .fetch_all(&mut *conn)
            .await
            .db()?;
        if plats.iter().any(|pl| native::oval_platform_matches(pl.as_deref().unwrap_or(""), did, fam, ver)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Match one host. Records a posture_scans row whatever happens.
pub async fn run_native(s: &S, host_id: &str, requested_by: Option<&str>, requested_by_name: &str) -> Res<Value> {
    let has_native = registry().get("native").is_some();
    let scan_id = start_scan(s, "native", "native", Some(host_id), "", "", requested_by, requested_by_name).await?;
    if !has_native || crate::clients::disabled_scanners(s).await.contains("native") {
        finish_scan(s, &scan_id, "skipped", Some("native scanner is disabled"), &[]).await?;
        return Ok(json!({"status": "skipped"}));
    }
    let mut conn = s.db.acquire().await.db()?;
    let (host, installed) = host_packages(&mut conn, host_id).await?;
    let snap = active_snapshot(&mut conn).await?;
    let host = match host {
        Some(h) if !matches!(h.get("collected_at"), None | Some(Value::Null)) && !installed.is_empty() => h,
        _ => {
            drop(conn);
            finish_scan(s, &scan_id, "skipped", Some("no host facts collected yet"), &[]).await?;
            return Ok(json!({"status": "skipped"}));
        }
    };
    let Some(scheme) = native::scheme_for(&hs(&host, "distro_family"), &hs(&host, "pkg_manager")) else {
        drop(conn);
        finish_scan(s, &scan_id, "skipped", Some(&format!("unsupported distribution '{}'", hs(&host, "distro_id"))), &[]).await?;
        return Ok(json!({"status": "skipped"}));
    };
    let Some(snap) = snap else {
        drop(conn);
        finish_scan(s, &scan_id, "skipped", Some("no active feed snapshot"), &[]).await?;
        return Ok(json!({"status": "skipped"}));
    };
    let (snap_id, snap_version) = (hs(&snap, "id"), hs(&snap, "version"));
    let packages = native::canonical_packages(&installed, scheme);
    let hostd = native::NativeHost {
        host_id: host_id.to_string(),
        hostname: hs(&host, "hostname"),
        distro_id: hs(&host, "distro_id"),
        distro_family: hs(&host, "distro_family"),
        distro_version: hs(&host, "distro_version"),
        pkg_manager: hs(&host, "pkg_manager"),
    };
    let mut records: Vec<ScanRecord> = vec![];
    let mut names: Vec<String> = packages.keys().cloned().collect();
    names.sort();
    for chunk in names.chunks(PKG_CHUNK) {
        let (osv, oval) = feed_rows(&mut conn, &snap_id, chunk, &hostd).await?;
        let sub: HashMap<String, String> = chunk.iter().map(|n| (n.clone(), packages[n].clone())).collect();
        records.extend(native::match_host(&hostd, &sub, &osv, &oval));
    }
    let is_covered = covered(&mut conn, &snap_id, &hostd).await?;
    drop(conn);
    let distro = format!("{} {}", hostd.distro_id, hostd.distro_version);
    let (created, updated, nfixed) = {
        let _g = WRITE_LOCK.lock().await;
        let mut tx = s.db.begin().await.db()?;
        let t = now();
        let (created, updated, seen) = apply_records(&mut tx, Some(&snap_id), host_id, &records, "native", t, None, "native").await?;
        let current: Vec<Finding> = sqlx::query(&format!("SELECT {FINDING_COLS} FROM posture_findings WHERE host_id=$1 AND status IN ('open', 'accepted')"))
            .bind(host_id)
            .fetch_all(&mut *tx)
            .await
            .db()?
            .iter()
            .map(finding_of)
            .collect();
        let fixed = fc::fixed_after_native(&current, &seen, &packages, Some(scheme), is_covered);
        if !fixed.is_empty() {
            for (i, _) in &fixed {
                sqlx::query("UPDATE posture_findings SET status='fixed', fixed_at=$1, updated_at=$1 WHERE id=$2")
                    .bind(t)
                    .bind(&current[*i].id)
                    .execute(&mut *tx)
                    .await
                    .db()?;
            }
            let evs: Vec<FindingEvent> = fixed
                .iter()
                .map(|(i, why)| FindingEvent { finding_id: current[*i].id.clone(), at: t, event: "fixed".into(), by: "native".into(), details: json!({"reason": why}) })
                .collect();
            add_events(&mut tx, &evs).await?;
        }
        tx.commit().await.db()?;
        (created, updated, fixed.len())
    };
    let warn = if is_covered { None } else { Some(format!("active feed has no advisories for {distro}; nothing was marked fixed from absence")) };
    finish_scan(s, &scan_id, "ok", warn.as_deref(), &[("findings_created", created as i64), ("findings_updated", updated as i64), ("findings_fixed", nfixed as i64)]).await?;
    let by_name = if requested_by_name.is_empty() { "posture-service" } else { requested_by_name };
    let _ = crate::audit::log_action(
        s,
        requested_by,
        by_name,
        "posture.native.scan",
        "host",
        host_id,
        json!({"scan_id": scan_id, "snapshot": snap_version, "created": created, "updated": updated, "fixed": nfixed, "covered": is_covered}),
        "",
        Some("success"),
        false,
    )
    .await;
    Ok(json!({"status": "ok", "created": created, "updated": updated, "fixed": nfixed, "covered": is_covered}))
}

pub async fn hosts_with_facts(s: &S) -> Res<Vec<String>> {
    sqlx::query_scalar("SELECT host_id FROM posture_hosts WHERE collected_at IS NOT NULL").fetch_all(&s.db).await.db()
}

// ── re-score after a feed activation ─────────────────────────────────────────

/// Refresh EPSS/KEV/risk on every open or accepted finding from the scoring snapshot.
pub async fn rescore_all(s: &S) -> Res<usize> {
    let mut n = 0;
    let mut last = String::new();
    let snapshot_id = {
        let mut conn = s.db.acquire().await.db()?;
        scoring_snapshot_id(&mut conn).await?
    };
    loop {
        let mut tx = s.db.begin().await.db()?;
        let rows = sqlx::query("SELECT id, cve_id, cvss, severity FROM posture_findings WHERE status != 'fixed' AND id > $1 ORDER BY id LIMIT $2")
            .bind(&last)
            .bind(BATCH as i64)
            .fetch_all(&mut *tx)
            .await
            .db()?;
        if rows.is_empty() {
            break;
        }
        let rows: Vec<(String, String, Option<f64>, String)> = rows
            .iter()
            .map(|r| {
                (
                    r.try_get::<String, _>("id").unwrap_or_default(),
                    r.try_get::<String, _>("cve_id").unwrap_or_default(),
                    r.try_get::<Option<f64>, _>("cvss").ok().flatten(),
                    r.try_get::<Option<String>, _>("severity").ok().flatten().unwrap_or_default(),
                )
            })
            .collect();
        last = rows.last().map(|r| r.0.clone()).unwrap_or_default();
        let cves: Vec<String> = rows.iter().map(|r| r.1.clone()).collect();
        let enrich = enrichment_for(&mut tx, snapshot_id.as_deref(), &cves).await?;
        for (fid, cve, cvss, sev) in &rows {
            let (e, p, k) = enrich.get(cve).copied().unwrap_or((None, None, false));
            sqlx::query("UPDATE posture_findings SET epss=$1, epss_percentile=$2, kev=$3, risk_score=$4, updated_at=$6 WHERE id=$5")
                .bind(e)
                .bind(p)
                .bind(k)
                .bind(crate::risk::risk_score(*cvss, sev, p, k) as i32)
                .bind(fid)
                .bind(now())
                .execute(&mut *tx)
                .await
                .db()?;
        }
        tx.commit().await.db()?;
        n += rows.len();
    }
    Ok(n)
}

/// New active feed: re-score everything, then re-match every host with facts.
pub fn after_feed_activation(s: &S) {
    let s = s.clone();
    tokio::spawn(async move {
        let r = async {
            rescore_all(&s).await?;
            let hosts = hosts_with_facts(&s).await?;
            enqueue_native(&s, hosts, None, "feed activation");
            Ok::<(), Fail>(())
        }
        .await;
        if r.is_err() {
            tracing::error!(target: "app.scanning", "post-activation rescore/rematch failed");
        }
    });
}

/// Start the native-scan worker: nothing to do until something is queued.
pub fn spawn(_s: &S) {}

// ── uploads (shared by the feed and scan imports) ────────────────────────────

/// `feeds.staging_root()`.
pub fn staging_root(s: &S) -> PathBuf {
    Path::new(&s.cfg.posture_data_dir).join("staging")
}

/// `feeds.new_work_dir()`.
pub fn new_work_dir(s: &S) -> Res<PathBuf> {
    let root = staging_root(s);
    if std::fs::create_dir_all(&root).is_err() {
        return Err(Fail::Unhandled);
    }
    Ok(root.join(uuid::Uuid::new_v4().simple().to_string()))
}

/// `_save_upload`: write the bytes to `dest` (must not exist); (sha256 hex, size).
pub fn save_upload(data: &[u8], dest: &Path, max_bytes: i64, too_big: &str) -> Res<(String, usize)> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(dest).map_err(|_| Fail::Unhandled)?;
    let mut h = Sha256::new();
    let mut size: i64 = 0;
    for chunk in data.chunks(1024 * 1024) {
        size += chunk.len() as i64;
        if size > max_bytes {
            return http(413, too_big.to_string());
        }
        h.update(chunk);
        f.write_all(chunk).map_err(|_| Fail::Unhandled)?;
    }
    if size == 0 {
        return http(400, "empty upload");
    }
    Ok((hex::encode(h.finalize()), size as usize))
}
