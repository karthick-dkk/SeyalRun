//! Feed snapshots (app/api/feeds.py + app/feeds.py): GET posture/feeds, POST posture/feeds/import,
//! POST posture/feeds/{id}/activate, the background row import and the startup reconciliation.
//!
//! Contract (keep): handle, startup.
//!
//! KNOWN-DIFF: Python streams the upload to disk, the Rust router holds it in memory. Both take
//! bundles up to POSTURE_FEED_MAX_BYTES (256 MiB by default); a body more than 1 MiB over that is
//! a 413 with "Request body too large" here instead of the POSTURE_FEED_MAX_BYTES message.

use crate::db::{row_map, Dbx};
use crate::deps;
use crate::feedbundle::{self, BundleError, VerifiedBundle};
use crate::fapi::{http, json_response, Fail, Res};
use crate::scanning::{self, multipart};
use crate::state::{iso, now_utc, S};
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

const BATCH: usize = 2000;

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// `feeds.trusted_keys()`.
pub fn trusted_keys(s: &S) -> Result<Vec<feedbundle::TrustedKey>, BundleError> {
    feedbundle::load_trusted_keys(&s.cfg.posture_feed_trusted_keys, &s.cfg.posture_feed_trusted_keys_file)
}

/// `feeds.snapshot_out`.
pub fn snapshot_out(m: &Map<String, Value>) -> Value {
    let stats = m.get("stats").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let mut sources = vec![];
    for name in feedbundle::SOURCES {
        if let Some(st) = stats.get(name) {
            let entries = st
                .as_object()
                .and_then(|o| o.get("entries"))
                .map(|e| crate::pyval::py_int(e).unwrap_or(0))
                .unwrap_or(0);
            sources.push(json!({"name": name, "entries": entries as i64}));
        }
    }
    let by_name = m.get("imported_by_name").filter(|v| crate::pyval::truthy(v)).cloned().unwrap_or_else(|| m.get("imported_by").cloned().unwrap_or(Value::Null));
    json!({
        "id": m.get("id").cloned().unwrap_or(Value::Null),
        "version": m.get("version").cloned().unwrap_or(Value::Null),
        "generated_at": m.get("generated_at").cloned().unwrap_or(Value::Null),
        "imported_at": m.get("imported_at").cloned().unwrap_or(Value::Null),
        "imported_by": by_name,
        "signed_by_key": m.get("signed_by_key").cloned().unwrap_or(Value::Null),
        "active": crate::db::b(m, "active"),
        "sources": sources,
        "status": m.get("status").cloned().unwrap_or(Value::Null),
        "error": m.get("error").cloned().unwrap_or(Value::Null),
        "activated_at": m.get("activated_at").cloned().unwrap_or(Value::Null),
    })
}

async fn list_feeds(c: &Ctx) -> Res<Response> {
    deps::caller(c)?;
    let rows = sqlx::query("SELECT * FROM posture_feed_snapshots ORDER BY imported_at DESC").fetch_all(&c.s.db).await.db()?;
    let out: Vec<Value> = rows.iter().map(|r| snapshot_out(&row_map(r))).collect();
    c.set_details(json!({"count": out.len()}));
    Ok(json_response(200, &Value::Array(out)))
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

async fn import_feed(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let mut form = multipart::read_form(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let mut errs = vec![];
    let file = multipart::file_field(&mut form, "file", &mut errs);
    let Some((filename, data)) = file.filter(|_| errs.is_empty()) else {
        return Err(Fail::Validation(errs));
    };
    let s = &c.s;
    let mut ad = Map::new();
    ad.insert("filename".into(), json!(clip(&filename, 200)));
    c.set_details(Value::Object(ad.clone()));
    let work = scanning::new_work_dir(s)?;
    let upload_path = with_suffix(&work, ".upload");
    let mut handed_off = false;
    let r = async {
        let (sha, size) = scanning::save_upload(&data, &upload_path, s.cfg.posture_feed_max_bytes, &format!("bundle exceeds POSTURE_FEED_MAX_BYTES ({} bytes)", s.cfg.posture_feed_max_bytes))?;
        drop(data);
        ad.insert("bundle_sha256".into(), json!(sha));
        ad.insert("size".into(), json!(size));
        c.set_details(Value::Object(ad.clone()));
        let (up, wk) = (upload_path.clone(), work.clone());
        let (max_u, max_m) = (s.cfg.posture_feed_max_unpacked_bytes, s.cfg.posture_feed_max_members);
        let s2 = s.clone();
        let verified = tokio::task::spawn_blocking(move || -> Result<VerifiedBundle, BundleError> {
            let names = feedbundle::unpack_bundle(&up, &wk, max_u.max(0) as u64, max_m.max(0) as u64)?;
            let keys = trusted_keys(&s2)?;
            feedbundle::verify_bundle(&wk, &names, &keys)
        })
        .await
        .map_err(|_| Fail::Unhandled)?;
        let _ = std::fs::remove_file(&upload_path);
        let bundle = match verified {
            Ok(b) => b,
            Err(e) => {
                ad.insert("reason".into(), json!(clip(&e.to_string(), 500)));
                c.set_details(Value::Object(ad.clone()));
                return http(400, e.to_string());
            }
        };
        ad.insert("version".into(), json!(bundle.version));
        ad.insert("signed_by_key".into(), json!(bundle.signed_by));
        c.set_details(Value::Object(ad.clone()));
        let mut tx = s.db.begin().await.db()?;
        let existing = sqlx::query("SELECT * FROM posture_feed_snapshots WHERE version=$1").bind(&bundle.version).fetch_optional(&mut *tx).await.db()?.map(|r| row_map(&r));
        if let Some(ex) = existing {
            let st = crate::db::s(&ex, "status");
            if st != "failed" {
                ad.insert("reason".into(), json!("duplicate version"));
                c.set_details(Value::Object(ad.clone()));
                return http(409, format!("feed version {} is already imported (snapshot {}, {})", bundle.version, crate::db::s(&ex, "id"), st));
            }
            sqlx::query("DELETE FROM posture_feed_snapshots WHERE id=$1").bind(crate::db::s(&ex, "id")).execute(&mut *tx).await.db()?;
        }
        let id = uuid::Uuid::new_v4().to_string();
        let mut stats = Map::new();
        for (name, _) in &bundle.files {
            stats.insert(name.clone(), json!({"entries": 0, "rows": 0}));
        }
        let imported_at = now_utc();
        sqlx::query(
            "INSERT INTO posture_feed_snapshots (id, version, generated_at, imported_at, imported_by, imported_by_name, signed_by_key, bundle_sha256, manifest, status, error, stats, active, activated_at, activated_by) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::text::json,'importing',NULL,$10::text::json,false,NULL,NULL)",
        )
        .bind(&id)
        .bind(&bundle.version)
        .bind(bundle.generated_at)
        .bind(imported_at)
        .bind(&caller.user_id)
        .bind(clip(&caller.username, 200))
        .bind(clip(&bundle.signed_by, 200))
        .bind(&sha)
        .bind(crate::pyval::dumps_db(&bundle.manifest))
        .bind(crate::pyval::dumps_db(&Value::Object(stats.clone())))
        .execute(&mut *tx)
        .await
        .db()?;
        let mut details = ad.clone();
        details.insert("manifest_sha256".into(), json!(bundle.manifest_sha256));
        let mut srcs = Map::new();
        for (k, v) in &bundle.files {
            srcs.insert(k.clone(), json!(v.len()));
        }
        details.insert("sources".into(), Value::Object(srcs));
        let a = crate::audit::log_action(s, Some(&caller.user_id), &caller.username, "posture.feed.import", "feed_snapshot", &id, Value::Object(details), &caller.ip, Some("accepted"), true).await;
        if a.is_err() {
            drop(tx);
            return http(503, "audit log unavailable; import refused");
        }
        tx.commit().await.db()?;
        c.mark_audited();
        let mut snap = Map::new();
        for (k, v) in [
            ("id", json!(id)),
            ("version", json!(bundle.version)),
            ("generated_at", bundle.generated_at.as_ref().map(|d| json!(iso(d))).unwrap_or(Value::Null)),
            ("imported_at", json!(iso(&imported_at))),
            ("imported_by", json!(caller.user_id)),
            ("imported_by_name", json!(clip(&caller.username, 200))),
            ("signed_by_key", json!(clip(&bundle.signed_by, 200))),
            ("active", json!(false)),
            ("stats", Value::Object(stats)),
            ("status", json!("importing")),
            ("error", Value::Null),
            ("activated_at", Value::Null),
        ] {
            snap.insert(k.into(), v);
        }
        let out = snapshot_out(&snap);
        start_import(s, id, bundle, work.clone(), (Some(caller.user_id.clone()), caller.username.clone()));
        handed_off = true;
        Ok(json_response(201, &out))
    }
    .await;
    let _ = std::fs::remove_file(&upload_path);
    if !handed_off {
        feedbundle::remove_tree(&work);
    }
    r
}

fn start_import(s: &S, snapshot_id: String, bundle: VerifiedBundle, work: PathBuf, actor: (Option<String>, String)) {
    let s = s.clone();
    tokio::spawn(async move { import_rows(&s, &snapshot_id, bundle, &work, actor).await });
}

/// Column types of the feed tables that are not text.
fn col_kind(col: &str) -> u8 {
    match col {
        "cvss" | "score" | "percentile" => b'f',
        "ransomware" => b'b',
        _ => b's',
    }
}

async fn insert_rows(s: &S, table: &str, rows: &[Map<String, Value>], snapshot_id: &str) -> Result<(), String> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut cols: Vec<String> = rows[0].keys().cloned().collect();
    cols.retain(|c| c != "snapshot_id");
    cols.push("snapshot_id".into());
    let mut tx = s.db.begin().await.map_err(|e| e.to_string())?;
    for chunk in rows.chunks(500) {
        let mut ph = vec![];
        let mut n = 1;
        for _ in chunk {
            let mut one = vec![];
            for _ in &cols {
                one.push(format!("${n}"));
                n += 1;
            }
            ph.push(format!("({})", one.join(",")));
        }
        let sql = format!(
            "INSERT INTO {table} ({}) VALUES {}",
            cols.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(","),
            ph.join(",")
        );
        let mut q = sqlx::query(&sql);
        for r in chunk {
            for c in &cols {
                let v = if c == "snapshot_id" { Value::String(snapshot_id.to_string()) } else { r.get(c).cloned().unwrap_or(Value::Null) };
                q = match col_kind(c) {
                    b'f' => q.bind(v.as_f64()),
                    b'b' => q.bind(match v {
                        Value::Bool(b) => Some(b),
                        Value::Null => None,
                        other => Some(crate::pyval::truthy(&other)),
                    }),
                    _ => q.bind(match v {
                        Value::Null => None,
                        Value::String(s) => Some(s),
                        other => Some(crate::pyval::py_str(&other)),
                    }),
                };
            }
        }
        q.execute(&mut *tx).await.map_err(|e| e.to_string())?;
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(())
}

fn table_of(source: &str) -> &'static str {
    match source {
        "osv" => "posture_feed_osv",
        "epss" => "posture_feed_epss",
        "kev" => "posture_feed_kev",
        _ => "posture_feed_oval",
    }
}

/// Background: parse every source into rows; mark the snapshot ready or failed and audit.
async fn import_rows(s: &S, snapshot_id: &str, bundle: VerifiedBundle, work: &Path, actor: (Option<String>, String)) {
    let mut stats = Map::new();
    let mut err: Option<String> = None;
    for (source, paths) in &bundle.files {
        let mut init = Map::new();
        init.insert("entries".into(), json!(0));
        init.insert("rows".into(), json!(0));
        stats.insert(source.clone(), Value::Object(init.clone()));
        let table = table_of(source);
        // The row iterator is not Send: a parser thread owns it and hands over one batch at a time.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(Result<Vec<feedbundle::Row>, String>, Map<String, Value>)>(1);
        let (src, ps) = (source.clone(), paths.clone());
        std::thread::spawn(move || {
            let mut it = feedbundle::iter_source(&src, &ps, init);
            loop {
                let r = it.next_batch(BATCH).map_err(|e| e.to_string());
                let stop = !matches!(&r, Ok(v) if !v.is_empty());
                if tx.blocking_send((r, it.stats().clone())).is_err() || stop {
                    return;
                }
            }
        });
        let mut nrows: i64 = 0;
        loop {
            let Some((batch, st)) = rx.recv().await else {
                err = Some("RuntimeError: feed parser stopped".into());
                break;
            };
            let mut st = st;
            st.insert("rows".into(), json!(nrows));
            stats.insert(source.clone(), Value::Object(st.clone()));
            let rows = match batch {
                Ok(r) => r,
                Err(e) => {
                    err = Some(e);
                    break;
                }
            };
            if rows.is_empty() {
                break;
            }
            if let Err(e) = insert_rows(s, table, &rows, snapshot_id).await {
                err = Some(format!("DBAPIError: {e}"));
                break;
            }
            nrows += rows.len() as i64;
            st.insert("rows".into(), json!(nrows));
            stats.insert(source.clone(), Value::Object(st));
        }
        if err.is_some() {
            break;
        }
    }
    let stats_v = Value::Object(stats);
    let result = match &err {
        None => {
            let _ = sqlx::query("UPDATE posture_feed_snapshots SET status='ready', stats=$1::text::json, error=NULL WHERE id=$2")
                .bind(crate::pyval::dumps_db(&stats_v))
                .bind(snapshot_id)
                .execute(&s.db)
                .await;
            "success"
        }
        Some(e) => {
            tracing::error!(target: "app.feeds", "feed import {} failed: {}", snapshot_id, e);
            purge_rows(s, snapshot_id).await;
            let _ = sqlx::query("UPDATE posture_feed_snapshots SET status='failed', stats=$1::text::json, error=$2 WHERE id=$3")
                .bind(crate::pyval::dumps_db(&stats_v))
                .bind(clip(e, 2000))
                .bind(snapshot_id)
                .execute(&s.db)
                .await;
            "failure"
        }
    };
    feedbundle::remove_tree(work);
    let mut details = Map::new();
    details.insert("version".into(), json!(bundle.version));
    details.insert("stats".into(), stats_v);
    if let Some(e) = &err {
        details.insert("error".into(), json!(clip(e, 500)));
    }
    let _ = crate::audit::log_action(s, actor.0.as_deref(), &actor.1, "posture.feed.import.complete", "feed_snapshot", snapshot_id, Value::Object(details), "", Some(result), false).await;
}

async fn purge_rows(s: &S, snapshot_id: &str) {
    for t in ["posture_feed_osv", "posture_feed_epss", "posture_feed_kev", "posture_feed_oval"] {
        if sqlx::query(&format!("DELETE FROM {t} WHERE snapshot_id=$1")).bind(snapshot_id).execute(&s.db).await.is_err() {
            tracing::error!(target: "app.feeds", "could not purge {} rows of failed snapshot {}", t, snapshot_id);
        }
    }
}

/// At startup: an `importing` snapshot whose task died with the previous process will never finish.
pub async fn fail_interrupted_imports(s: &S) -> Res<()> {
    let stuck: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_feed_snapshots WHERE status='importing'").fetch_all(&s.db).await.db()?;
    for sid in stuck {
        purge_rows(s, &sid).await;
        sqlx::query("UPDATE posture_feed_snapshots SET status='failed', error=$1 WHERE id=$2")
            .bind("import interrupted by a service restart \u{2014} import the bundle again")
            .bind(&sid)
            .execute(&s.db)
            .await
            .db()?;
    }
    feedbundle::remove_tree(&scanning::staging_root(s));
    Ok(())
}

/// Lifespan work (app/main.py): uploads dir, trusted-keys check, `feeds.fail_interrupted_imports`.
pub async fn startup(s: &S) {
    let data = Path::new(&s.cfg.posture_data_dir);
    if std::fs::create_dir_all(data.join("uploads")).is_err() {
        tracing::warn!(target: "app.main", "posture data dir {} is not writable; feed import will fail", data.display());
    }
    if let Err(e) = trusted_keys(s) {
        tracing::error!(target: "app.main", "POSTURE_FEED_TRUSTED_KEYS is invalid: {}", e);
    }
    let s2 = s.clone();
    // Python awaits this before serving; the database may not be up yet, so retry briefly.
    tokio::spawn(async move {
        for _ in 0..30 {
            if fail_interrupted_imports(&s2).await.is_ok() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        tracing::error!(target: "app.main", "could not reconcile interrupted feed imports");
    });
}

async fn activate_feed(c: &Ctx, snapshot_id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let s = &c.s;
    let mut tx = s.db.begin().await.db()?;
    let snap = sqlx::query("SELECT * FROM posture_feed_snapshots WHERE id=$1").bind(snapshot_id).fetch_optional(&mut *tx).await.db()?.map(|r| row_map(&r));
    let Some(snap) = snap else { return http(404, "feed snapshot not found") };
    let version = crate::db::s(&snap, "version");
    c.set_details(json!({"version": version}));
    let st = crate::db::s(&snap, "status");
    if st != "ready" {
        return http(409, format!("snapshot {version} is {st}; only a ready snapshot can be activated"));
    }
    let previous: Vec<String> = sqlx::query_scalar("SELECT version FROM posture_feed_snapshots WHERE active IS true").fetch_all(&mut *tx).await.db()?;
    sqlx::query("UPDATE posture_feed_snapshots SET active=false WHERE id != $1").bind(snapshot_id).execute(&mut *tx).await.db()?;
    sqlx::query("UPDATE posture_feed_snapshots SET active=true, activated_at=$1, activated_by=$2 WHERE id=$3")
        .bind(now_utc())
        .bind(&caller.user_id)
        .bind(snapshot_id)
        .execute(&mut *tx)
        .await
        .db()?;
    let a = crate::audit::log_action(
        s,
        Some(&caller.user_id),
        &caller.username,
        "posture.feed.activate",
        "feed_snapshot",
        snapshot_id,
        json!({"version": version, "previous_active": previous}),
        &caller.ip,
        Some("success"),
        true,
    )
    .await;
    if a.is_err() {
        drop(tx);
        return http(503, "audit log unavailable; activation refused");
    }
    tx.commit().await.db()?;
    let snap = sqlx::query("SELECT * FROM posture_feed_snapshots WHERE id=$1").bind(snapshot_id).fetch_one(&s.db).await.db()?;
    c.mark_audited();
    scanning::after_feed_activation(s);
    Ok(json_response(200, &snapshot_out(&row_map(&snap))))
}

pub async fn handle(c: &Ctx, m: &str, t: &str, cap: &[String], raw: &[u8]) -> Option<Res<Response>> {
    Some(match (m, t.strip_prefix("/api/v1/posture").unwrap_or("")) {
        ("GET", "/feeds") => list_feeds(c).await,
        ("POST", "/feeds/import") => import_feed(c, raw).await,
        ("POST", "/feeds/{snapshot_id}/activate") => activate_feed(c, &cap[0]).await,
        _ => return None,
    })
}
