//! Port of app/compliance_engine.py and app/api/compliance.py (4.3): benchmark imports, framework
//! status, the scope of a framework, what people record on a control, and snapshots. What a status means is in sr-compliance and docs/COMPLIANCE.md.

use crate::benchmarks::{self, ReadErr, Report};
use crate::bodyv::{model_obj, FieldsExt};
use crate::db::{self, Dbx, Val};
use crate::deps::{self, Caller};
use crate::fapi::{check_str_len, http, json_response, Fail, Fields, Res, VErr};
use crate::patchutil::audit_critical;
use crate::policy_engine::pol_db::{self, all, now, one, ts};
use crate::pystr::clip;
use crate::scanning::{self, multipart};
use crate::scan_api;
use crate::{clients, pyval, Ctx};
use axum::response::Response;
use chrono::{Duration, NaiveDate, Utc};
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

type Row = Map<String, Value>;
/// framework -> control id -> kind -> the record in force
type Records = HashMap<String, HashMap<String, BTreeMap<String, Row>>>;

const KEEP_RUNS: i64 = 5;
const MAX_CACHED: usize = 64;
/// One letter per result in posture_benchmark_runs.results.
const LETTERS: [(&str, char); 7] =
    [("pass", 'p'), ("fail", 'f'), ("error", 'e'), ("unknown", 'u'), ("notapplicable", 'n'), ("notchecked", 'c'), ("informational", 'i')];
/// Everything of a run but its results: what an API answer needs.
const RUN_COLS: &str = "id,host_id,hostname,content_id,benchmark_id,benchmark_version,profile_id,profile_title,level,tool,target,evaluated_at,sha256,counts,imported_by_name,imported_at";

fn rx(cell: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(p).expect("regex"))
}

// ── storing ──────────────────────────────────────────────────────────────────

fn content_rules(rep: &Report) -> Value {
    Value::Array(rep.rules.iter().map(|r| json!([r.rule_id, r.title, r.severity, r.refs])).collect())
}

async fn content(tx: &mut PgConnection, rep: &Report) -> Result<String, sqlx::Error> {
    let rules = content_rules(rep);
    let sha = hex::encode(Sha256::digest(pyval::dumps_response(&json!([rep.benchmark_id, rules])).as_bytes()));
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM posture_benchmark_contents WHERE sha256=$1").bind(&sha).fetch_optional(&mut *tx).await?;
    if let Some(id) = found {
        return Ok(id);
    }
    let id = uuid::Uuid::new_v4().to_string();
    let cols = [("id", Val::S(id.clone())), ("sha256", Val::S(sha)), ("benchmark_id", Val::S(rep.benchmark_id.clone())), ("rules", Val::J(rules)), ("created_at", Val::T(now()))];
    pol_db::insert(tx, "posture_benchmark_contents", &cols).await?;
    Ok(id)
}

/// The runs, and any rule content no other run uses.
pub async fn drop_runs(tx: &mut PgConnection, ids: &[String]) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    // a scan stored meanwhile could rely on content that is about to go
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(7_430_001_i64).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM posture_benchmark_runs WHERE id = ANY($1)").bind(ids).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM posture_benchmark_contents WHERE id NOT IN (SELECT content_id FROM posture_benchmark_runs)").execute(&mut *tx).await?;
    Ok(())
}

pub async fn forget_host(tx: &mut PgConnection, host_id: &str) -> Result<usize, sqlx::Error> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_benchmark_runs WHERE host_id=$1").bind(host_id).fetch_all(&mut *tx).await?;
    drop_runs(tx, &ids).await?;
    Ok(ids.len())
}

pub async fn find_run(conn: &mut PgConnection, host_id: &str, sha: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM posture_benchmark_runs WHERE host_id=$1 AND sha256=$2").bind(host_id).bind(sha).fetch_optional(conn).await
}

/// Serialised, so two imports cannot both create one content row. Returns the run's id.
/// `by`: user id and name.
pub async fn store(tx: &mut PgConnection, rep: &Report, host_id: &str, hostname: &str, sha: &str, by: (&str, &str)) -> Result<String, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(7_430_001_i64).execute(&mut *tx).await?;
    if let Some(id) = find_run(tx, host_id, sha).await? {
        return Ok(id);
    }
    let content_id = content(tx, rep).await?;
    let id = uuid::Uuid::new_v4().to_string();
    let results: String = rep.rules.iter().map(|r| LETTERS.iter().find(|(n, _)| *n == r.result).map_or('u', |(_, l)| *l)).collect();
    let s = |x: &str| Val::S(x.to_string());
    let cols = [
        ("id", s(&id)),
        ("host_id", s(host_id)),
        ("hostname", Val::S(clip(hostname, 255))),
        ("content_id", Val::S(content_id)),
        ("benchmark_id", s(&rep.benchmark_id)),
        ("benchmark_version", s(&rep.benchmark_version)),
        ("profile_id", s(&rep.profile_id)),
        ("profile_title", s(&rep.profile_title)),
        ("level", Val::OI(rep.level)),
        ("tool", s(&rep.tool)),
        ("target", s(&rep.target)),
        ("evaluated_at", Val::T(rep.evaluated_at)),
        ("sha256", s(sha)),
        ("counts", Val::J(rep.counts())),
        ("results", Val::S(results)),
        ("imported_by", s(by.0)),
        ("imported_by_name", s(by.1)),
        ("imported_at", Val::T(now())),
    ];
    pol_db::insert(tx, "posture_benchmark_runs", &cols).await?;
    let old: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM posture_benchmark_runs WHERE host_id=$1 AND benchmark_id=$2 AND profile_id=$3 ORDER BY evaluated_at DESC, id DESC OFFSET $4",
    )
    .bind(host_id)
    .bind(&rep.benchmark_id)
    .bind(&rep.profile_id)
    .bind(KEEP_RUNS)
    .fetch_all(&mut *tx)
    .await?;
    drop_runs(tx, &old).await?;
    Ok(id)
}

// ── reading ──────────────────────────────────────────────────────────────────

/// The newest run per host + benchmark + profile, oldest first.
async fn current_runs(c: &Ctx, allowed: Option<&BTreeSet<String>>, results: bool) -> Res<Vec<Row>> {
    let only: Option<Vec<String>> = allowed.map(|a| a.iter().cloned().collect());
    let extra = if results { ",results" } else { "" };
    let sql = format!(
        "SELECT * FROM (SELECT DISTINCT ON (host_id, benchmark_id, profile_id) {RUN_COLS}{extra} FROM posture_benchmark_runs \
         WHERE $1::text[] IS NULL OR host_id = ANY($1) ORDER BY host_id, benchmark_id, profile_id, evaluated_at DESC, id DESC) r ORDER BY evaluated_at, id"
    );
    Ok(db::rows(&sqlx::query(&sql).bind(only).fetch_all(&c.s.db).await.db()?))
}

fn fresh(run: &Row) -> bool {
    ts(run, "evaluated_at").is_some_and(|t| t >= now() - Duration::days(sr_compliance::MAX_AGE_DAYS))
}

struct RuleInfo {
    rule_id: String,
    title: String,
    severity: String,
    /// (framework, control id, reference); "cis" holds sections
    links: Vec<(&'static str, String, String)>,
}

impl RuleInfo {
    fn links<'a>(&'a self, fw: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.links.iter().filter(move |l| l.0 == fw).map(|l| (l.1.as_str(), l.2.as_str()))
    }
}

/// The result of one rule on one host.
#[derive(Clone, Copy)]
struct Hit<'a> {
    rule: &'a RuleInfo,
    result: &'static str,
    run_id: &'a str,
    fresh: bool,
}

type Contents = HashMap<String, Arc<Vec<RuleInfo>>>;
/// control id -> host id -> hits
type Per<'a> = BTreeMap<&'a str, BTreeMap<&'a str, Vec<Hit<'a>>>>;

fn rule_info(rules: &Value) -> Vec<RuleInfo> {
    let text = |v: &Value| v.as_str().unwrap_or("").to_string();
    rules
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            let refs: Vec<(String, String)> = r[3].as_array().into_iter().flatten().map(|x| (text(&x[0]), text(&x[1]))).collect();
            let rule_id = text(&r[0]);
            RuleInfo { links: sr_compliance::map_rule(&rule_id, &refs), title: text(&r[1]), severity: text(&r[2]), rule_id }
        })
        .collect()
}

/// The mapped rules of the runs' contents. A content row never changes, so its mapping is kept.
async fn contents_of(c: &Ctx, runs: &[Row]) -> Res<Contents> {
    static CACHE: OnceLock<Mutex<Contents>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let need: BTreeSet<String> = runs.iter().map(|r| db::s(r, "content_id")).collect();
    let (mut have, missing) = {
        let g = cache.lock().unwrap_or_else(|e| e.into_inner());
        let have: Contents = need.iter().filter_map(|k| g.get(k).map(|v| (k.clone(), v.clone()))).collect();
        let missing: Vec<String> = need.into_iter().filter(|k| !have.contains_key(k)).collect();
        (have, missing)
    };
    if !missing.is_empty() {
        let rows = sqlx::query("SELECT id, rules FROM posture_benchmark_contents WHERE id = ANY($1)").bind(&missing).fetch_all(&c.s.db).await.db()?;
        for r in db::rows(&rows) {
            have.insert(db::s(&r, "id"), Arc::new(rule_info(r.get("rules").unwrap_or(&Value::Null))));
        }
        let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() + missing.len() > MAX_CACHED {
            g.clear();
        }
        for k in missing {
            if let Some(v) = have.get(&k) {
                g.insert(k, v.clone());
            }
        }
    }
    Ok(have)
}

fn today() -> String {
    Utc::now().date_naive().to_string()
}

/// Active and not past their last day. Of two of one kind the newer counts.
async fn records_in_force(c: &Ctx) -> Res<Records> {
    let rows = db::rows(&sqlx::query("SELECT * FROM posture_compliance_records WHERE state='active' ORDER BY created_at, id").fetch_all(&c.s.db).await.db()?);
    let mut out = Records::new();
    for r in rows {
        if db::so(&r, "valid_until").is_none_or(|d| d >= today()) {
            out.entry(db::s(&r, "framework")).or_default().entry(db::s(&r, "control_id")).or_default().insert(db::s(&r, "kind"), r);
        }
    }
    Ok(out)
}

fn record_out(r: &Row) -> Value {
    let state = db::s(r, "state");
    let late = ["active", "pending"].contains(&state.as_str()) && db::so(r, "valid_until").is_some_and(|d| d < today());
    let mut o = Map::new();
    for k in [
        "id", "framework", "control_id", "title", "kind", "state", "text", "evidence", "valid_until", "created_by", "created_by_name", "created_at",
        "decided_by_name", "decided_note", "decided_at", "ended_by_name", "ended_at",
    ] {
        o.insert(k.into(), r.get(k).cloned().unwrap_or(Value::Null));
    }
    if late {
        o.insert("state".into(), json!("expired"));
    }
    Value::Object(o)
}

/// For somebody who sees only some of the hosts, without the words: they may name the others.
fn record_for(r: &Row, all_hosts: bool) -> Value {
    let mut v = record_out(r);
    if !all_hosts {
        if v["kind"] != "owner" {
            v["text"] = json!("Shown only to people who can see every host.");
        }
        v["evidence"] = json!("");
        v["decided_note"] = json!("");
    }
    v
}

/// The hosts one framework applies to, already narrowed to what the caller sees.
#[derive(Default)]
struct Scope {
    hosts: BTreeMap<String, String>,
    group_ids: Vec<String>,
}

async fn scopes(c: &Ctx, keys: &[String], allowed: Option<&BTreeSet<String>>) -> Res<HashMap<String, Scope>> {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT framework, group_id FROM posture_compliance_scopes WHERE framework = ANY($1)")
        .bind(keys)
        .fetch_all(&c.s.db)
        .await
        .db()?;
    let mut groups: HashMap<&str, BTreeSet<String>> = HashMap::new();
    for (k, g) in &rows {
        groups.entry(k).or_default().insert(g.clone());
    }
    let mut linux = BTreeMap::new();
    for h in clients::inventory_hosts(&c.s).await? {
        if crate::policy_pure::eligible(&h) {
            let id = pyval::py_str(h.get("id").unwrap_or(&Value::Null));
            let name = h.get("name").filter(|n| pyval::truthy(n)).map(pyval::py_str).unwrap_or_else(|| id.clone());
            linux.insert(id, name);
        }
    }
    let mut out = HashMap::new();
    for k in keys {
        let mut hosts = linux.clone();
        let mine = groups.get(k.as_str());
        if let Some(g) = mine {
            let inside = clients::hosts_in_groups(&c.s, g).await?;
            hosts.retain(|h, _| inside.contains(h));
        }
        if let Some(a) = allowed {
            hosts.retain(|h, _| a.contains(h));
        }
        out.insert(k.clone(), Scope { hosts, group_ids: mine.map(|g| g.iter().cloned().collect()).unwrap_or_default() });
    }
    Ok(out)
}

/// The framework a CIS profile run belongs to. None for any other profile: its rules may name CIS
/// sections too, but it was not a scan against the CIS benchmark.
fn cis_key(run: &Row) -> Option<String> {
    if run.get("level").is_none_or(Value::is_null) || !db::s(run, "profile_title").to_uppercase().starts_with("CIS ") {
        return None;
    }
    let part = |col: &str, mark: &str| -> String {
        let v = db::s(run, col);
        let tail = v.rsplit(mark).next().unwrap_or("");
        tail.chars().take(140).map(|c| if c.is_ascii_alphanumeric() || "_.-".contains(c) { c } else { '_' }).collect()
    };
    Some(format!("cis:{}:{}", part("benchmark_id", "content_benchmark_"), part("profile_id", "content_profile_")))
}

fn run_out(r: &Row, current: bool) -> Map<String, Value> {
    let mut o = Map::new();
    for k in ["id", "host_id", "hostname", "benchmark_id", "benchmark_version", "profile_id", "profile_title", "level", "tool", "target", "evaluated_at", "counts"] {
        o.insert(k.into(), r.get(k).cloned().unwrap_or(Value::Null));
    }
    o.insert("fresh".into(), json!(fresh(r)));
    o.insert("current".into(), json!(current));
    o.insert("framework".into(), json!(cis_key(r)));
    for k in ["imported_by_name", "imported_at"] {
        o.insert(k.into(), r.get(k).cloned().unwrap_or(Value::Null));
    }
    o
}

struct Status {
    status: &'static str,
    /// before what people recorded
    scan: &'static str,
    assessed: usize,
    failing: usize,
}

impl Status {
    fn put(&self, o: &mut Map<String, Value>) {
        o.insert("status".into(), json!(self.status));
        o.insert("hosts_assessed".into(), json!(self.assessed));
        o.insert("hosts_failing".into(), json!(self.failing));
        o.insert("scan_status".into(), json!(self.scan));
    }
}

fn status_of(coverage: &str, hosts: Option<&BTreeMap<&str, Vec<Hit>>>, scope: &Scope, recorded: Option<&BTreeMap<String, Row>>) -> Status {
    let states: Vec<&str> = hosts
        .into_iter()
        .flat_map(|h| h.values())
        .map(|hits| {
            let fresh: Vec<&str> = hits.iter().filter(|x| x.fresh).map(|x| x.result).collect();
            match sr_compliance::host_status(&fresh, true) {
                "failing" => "failing",
                _ => sr_compliance::host_status(&hits.iter().map(|x| x.result).collect::<Vec<_>>(), fresh.len() == hits.len()),
            }
        })
        .collect();
    let scan = sr_compliance::control_status(coverage, &states, scope.hosts.len());
    let lost = !scope.group_ids.is_empty() && scope.hosts.is_empty() && coverage != "manual";
    Status {
        status: sr_compliance::with_records(scan, |k| recorded.is_some_and(|r| r.contains_key(k)), lost),
        scan,
        assessed: states.len(),
        failing: states.iter().filter(|s| **s == "failing").count(),
    }
}

/// The current runs and scopes one request works with.
struct View {
    runs: Vec<Row>,
    /// CIS framework -> indexes into runs, oldest first
    cis: BTreeMap<String, Vec<usize>>,
    scopes: HashMap<String, Scope>,
    contents: Contents,
    records: Records,
    /// the caller sees every host
    all_hosts: bool,
}

impl View {
    async fn load(c: &Ctx, caller: &Caller, key: Option<&str>) -> Res<View> {
        let allowed = clients::visible_host_ids(&c.s, caller).await?;
        let runs = current_runs(c, allowed.as_ref(), true).await?;
        let mut cis: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, r) in runs.iter().enumerate() {
            if let Some(k) = cis_key(r) {
                cis.entry(k).or_default().push(i);
            }
        }
        let keys: Vec<String> = sr_compliance::catalog().frameworks.iter().map(|f| f.key.clone()).chain(cis.keys().cloned()).collect();
        let mut scopes = scopes(c, &keys, allowed.as_ref()).await?;
        for (k, idx) in &cis {
            if let Some(s) = scopes.get_mut(k).filter(|s| s.group_ids.is_empty()) {
                // a benchmark fits one distribution: without groups, only the hosts scanned with it
                let scanned: BTreeSet<String> = idx.iter().map(|i| db::s(&runs[*i], "host_id")).collect();
                s.hosts.retain(|h, _| scanned.contains(h));
            }
        }
        let contents = contents_of(c, &runs).await?;
        if key.is_some_and(|k| !scopes.contains_key(k)) {
            return http(404, "framework not found");
        }
        Ok(View { runs, cis, scopes, contents, records: records_in_force(c).await?, all_hosts: allowed.is_none() })
    }

    fn recorded(&self, key: &str, control_id: &str) -> Option<&BTreeMap<String, Row>> {
        self.records.get(key)?.get(control_id)
    }

    /// A rule that two current runs of a host both report counts once, from the newer scan.
    fn per<'a>(&'a self, key: &'a str) -> Per<'a> {
        let scope = &self.scopes[key];
        let cis = self.cis.get(key);
        let picked: Vec<&Row> = match cis {
            Some(idx) => idx.iter().map(|i| &self.runs[*i]).collect(),
            None => self.runs.iter().collect(),
        };
        let mut facts: HashMap<&str, HashMap<&str, Hit>> = HashMap::new();
        for run in picked {
            let col = |k: &str| run.get(k).and_then(Value::as_str).unwrap_or("");
            let Some((host, _)) = scope.hosts.get_key_value(col("host_id")) else { continue };
            let Some(rules) = self.contents.get(col("content_id")) else { continue };
            let (ok, run_id, mine) = (fresh(run), col("id"), facts.entry(host).or_default());
            for (rule, letter) in rules.iter().zip(col("results").chars()) {
                let result = LETTERS.iter().find(|(_, l)| *l == letter).map_or("unknown", |(n, _)| *n);
                mine.insert(&rule.rule_id, Hit { rule, result, run_id, fresh: ok });
            }
        }
        let mut per: Per = BTreeMap::new();
        for (host, hits) in facts {
            for (rule_id, hit) in hits {
                if cis.is_some() {
                    per.entry(rule_id).or_default().entry(host).or_default().push(hit);
                    continue;
                }
                let mut last = "";
                for (cid, _) in hit.rule.links(key) {
                    // sorted, so a control named by several references is counted once
                    if cid != last {
                        per.entry(cid).or_default().entry(host).or_default().push(hit);
                        last = cid;
                    }
                }
            }
        }
        per
    }

    /// (control id, status), in catalog or rule order.
    fn evaluate<'a>(&'a self, key: &str, per: &Per<'a>) -> Vec<(&'a str, Status)> {
        let scope = &self.scopes[key];
        if self.cis.contains_key(key) {
            return per.iter().map(|(id, hosts)| (*id, status_of("full", Some(hosts), scope, self.recorded(key, id)))).collect();
        }
        let Some(f) = sr_compliance::catalog().framework(key) else { return vec![] };
        f.controls.iter().map(|c| (c.id.as_str(), status_of(&c.coverage, per.get(c.id.as_str()), scope, self.recorded(key, &c.id)))).collect()
    }

    fn summary(&self, key: &str, per: &[(&str, Status)]) -> Map<String, Value> {
        let newest = self.cis.get(key).and_then(|i| i.last()).map(|i| &self.runs[*i]);
        let states: Vec<&str> = per.iter().map(|(_, s)| s.status).collect();
        let scope = &self.scopes[key];
        let mut counts = Map::new();
        for s in sr_compliance::STATUSES {
            counts.insert(s.into(), json!(states.iter().filter(|x| **x == s).count()));
        }
        let label = match newest {
            Some(r) => db::s(r, "profile_title"),
            None => sr_compliance::catalog().framework(key).map(|f| f.label.clone()).unwrap_or_default(),
        };
        let mut o = Map::new();
        o.insert("key".into(), json!(key));
        o.insert("label".into(), json!(label));
        o.insert("kind".into(), json!(if newest.is_some() { "benchmark" } else { "standard" }));
        o.insert("level".into(), newest.and_then(|r| r.get("level").cloned()).unwrap_or(Value::Null));
        o.insert("controls".into(), json!(states.len()));
        o.insert("counts".into(), Value::Object(counts));
        o.insert("score".into(), json!(sr_compliance::score(&states)));
        o.insert("hosts_in_scope".into(), json!(scope.hosts.len()));
        o.insert("group_ids".into(), json!(scope.group_ids));
        o
    }
}

/// Hosts may have been scanned with different versions of the content: the first host's wording is shown.
fn rule_of<'a>(hosts: &BTreeMap<&str, Vec<Hit<'a>>>) -> Option<&'a RuleInfo> {
    hosts.values().next().and_then(|h| h.first()).map(|h| h.rule)
}

// ── routes ───────────────────────────────────────────────────────────────────

async fn list_frameworks(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let v = View::load(c, &caller, None).await?;
    let items: Vec<Value> = tokio::task::block_in_place(|| {
        let keys = v.cis.keys().map(String::as_str).chain(sr_compliance::catalog().frameworks.iter().map(|f| f.key.as_str()));
        keys.map(|k| Value::Object(v.summary(k, &v.evaluate(k, &v.per(k))))).collect()
    });
    Ok(json_response(200, &json!({"items": items, "max_age_days": sr_compliance::MAX_AGE_DAYS})))
}

async fn get_framework(c: &Ctx, key: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let v = View::load(c, &caller, Some(key)).await?;
    Ok(json_response(200, &Value::Object(detail(&v, key))))
}

/// What GET /frameworks/{key} answers.
fn detail(v: &View, key: &str) -> Row {
    tokio::task::block_in_place(|| {
        let per = v.per(key);
        let states = v.evaluate(key, &per);
        let mut items: Vec<(Vec<u32>, Map<String, Value>)> = vec![];
        for (id, st) in &states {
            let mut o = Map::new();
            let mut put = |title: &str, group: &str, coverage: &str, severity: Value| {
                o.insert("id".into(), json!(id));
                o.insert("title".into(), json!(title));
                o.insert("group".into(), json!(group));
                o.insert("coverage".into(), json!(coverage));
                o.insert("severity".into(), severity);
            };
            let mut order = vec![];
            if let Some(rule) = v.cis.contains_key(key).then(|| per.get(id).and_then(rule_of)).flatten() {
                let section = rule.links("cis").next().map_or("", |l| l.0);
                put(&rule.title, section, "full", json!(rule.severity));
                order = if section.is_empty() { vec![999] } else { section.split('.').filter_map(|x| x.parse().ok()).collect() };
            } else if let Some(ctl) = sr_compliance::catalog().framework(key).and_then(|f| f.control(id)) {
                put(&ctl.title, &ctl.group, &ctl.coverage, Value::Null);
            }
            st.put(&mut o);
            let recorded: Vec<Value> = v.recorded(key, id).into_iter().flat_map(|r| r.values()).map(|r| record_for(r, v.all_hosts)).collect();
            o.insert("records".into(), json!(recorded));
            items.push((order, o));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0)); // stable: rule-id order within a section
        let mut out = v.summary(key, &states);
        out.insert("items".into(), Value::Array(items.into_iter().map(|(_, o)| Value::Object(o)).collect()));
        out
    })
}

async fn get_control(c: &Ctx, key: &str, control_id: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let v = View::load(c, &caller, Some(key)).await?;
    let scope = &v.scopes[key];
    let per = tokio::task::block_in_place(|| v.per(key));
    let none = BTreeMap::new();
    let hosts = per.get(control_id).unwrap_or(&none);
    let (title, coverage) = if v.cis.contains_key(key) {
        match rule_of(hosts) {
            Some(r) => (r.title.as_str(), "full"),
            None => return http(404, "control not found"),
        }
    } else {
        match sr_compliance::catalog().framework(key).and_then(|f| f.control(control_id)) {
            Some(x) => (x.title.as_str(), x.coverage.as_str()),
            None => return http(404, "control not found"),
        }
    };
    let mut rules: BTreeMap<&str, (&RuleInfo, Vec<&str>, Vec<Value>)> = BTreeMap::new();
    for (host_id, hits) in hosts {
        for hit in hits {
            let e = rules.entry(&hit.rule.rule_id).or_insert_with(|| (hit.rule, vec![], vec![]));
            for (cid, r) in hit.rule.links(key) {
                if cid == control_id && !r.is_empty() && !e.1.contains(&r) {
                    e.1.push(r);
                }
            }
            e.2.push(json!({"host_id": host_id, "hostname": scope.hosts.get(*host_id), "result": hit.result, "fresh": hit.fresh, "run_id": hit.run_id}));
        }
    }
    let mut o = Map::new();
    o.insert("framework".into(), json!(key));
    o.insert("id".into(), json!(control_id));
    o.insert("title".into(), json!(title));
    o.insert("coverage".into(), json!(coverage));
    status_of(coverage, Some(hosts), scope, v.recorded(key, control_id)).put(&mut o);
    let history = sqlx::query("SELECT * FROM posture_compliance_records WHERE framework=$1 AND control_id=$2 ORDER BY created_at DESC, id DESC LIMIT 200");
    let history = db::rows(&history.bind(key).bind(control_id).fetch_all(&c.s.db).await.db()?);
    o.insert("kinds".into(), json!(kinds(&v, key)));
    o.insert("records".into(), json!(history.iter().map(|r| record_for(r, v.all_hosts)).collect::<Vec<_>>()));
    o.insert("hosts_in_scope".into(), json!(scope.hosts.len()));
    let rules: Vec<Value> = rules
        .into_values()
        .map(|(r, refs, hosts)| json!({"rule_id": r.rule_id, "title": r.title, "severity": r.severity, "refs": refs, "hosts": hosts}))
        .collect();
    o.insert("rules".into(), json!(rules));
    let without: Vec<Value> =
        scope.hosts.iter().filter(|(h, _)| !hosts.contains_key(h.as_str())).take(500).map(|(h, n)| json!({"host_id": h, "hostname": n})).collect();
    o.insert("hosts_without_result".into(), json!(without));
    Ok(json_response(200, &Value::Object(o)))
}

/// Which host groups (and their child groups) the framework applies to. Empty = the default.
async fn set_scope(c: &Ctx, key: &str, raw: &[u8]) -> Res<Response> {
    static KEY: OnceLock<Regex> = OnceLock::new();
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let mut f = Fields::new(&o);
    let ids = f.list_str("group_ids", true, None, Some(500));
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    if sr_compliance::catalog().framework(key).is_none() && !rx(&KEY, r"^cis:[A-Za-z0-9_.-]{1,140}:[A-Za-z0-9_.-]{1,140}\z").is_match(key) {
        return http(404, "framework not found");
    }
    let ids: BTreeSet<String> = ids.unwrap_or_default().into_iter().collect();
    if ids.iter().any(|i| i.is_empty() || i.chars().count() > 36) {
        return http(400, "group_ids must be host group ids");
    }
    let mut tx = c.s.db.begin().await.db()?;
    lock(&mut tx).await?;
    let mut before: Vec<String> =
        sqlx::query_scalar("SELECT group_id FROM posture_compliance_scopes WHERE framework=$1").bind(key).fetch_all(&mut *tx).await.db()?;
    before.sort();
    // A group already saved may have been deleted since; only a new id must exist.
    if ids.iter().any(|i| !before.contains(i)) {
        let known = crate::clients::host_groups(&c.s).await?;
        let known: BTreeSet<&str> = known.iter().filter_map(|g| g["id"].as_str()).collect();
        if ids.iter().any(|i| !before.contains(i) && !known.contains(i.as_str())) {
            return http(400, "group_ids must be host group ids");
        }
    }
    audit_critical(c, &caller, "posture.compliance.scope", "compliance", key, json!({"framework": key, "before": before, "after": ids})).await?;
    sqlx::query("DELETE FROM posture_compliance_scopes WHERE framework=$1").bind(key).execute(&mut *tx).await.db()?;
    for g in &ids {
        let cols = [
            ("id", Val::S(uuid::Uuid::new_v4().to_string())),
            ("framework", Val::S(key.to_string())),
            ("group_id", Val::S(g.clone())),
            ("created_by", Val::S(caller.user_id.clone())),
            ("created_by_name", Val::S(caller.username.clone())),
            ("created_at", Val::T(now())),
        ];
        pol_db::insert(&mut tx, "posture_compliance_scopes", &cols).await.db()?;
    }
    tx.commit().await.db()?;
    Ok(json_response(200, &json!({"framework": key, "group_ids": ids})))
}

// ── what people record on a control ──────────────────────────────────────────

fn kinds(v: &View, key: &str) -> &'static [&'static str] {
    if v.cis.contains_key(key) {
        &sr_compliance::BENCHMARK_KINDS
    } else {
        &sr_compliance::STANDARD_KINDS
    }
}

/// A date from today to MAX_RECORD_DAYS ahead: nothing recorded here holds without a new look at it.
fn last_day(value: Option<&str>) -> Res<String> {
    static DAY: OnceLock<Regex> = OnceLock::new();
    let first = Utc::now().date_naive();
    let max = sr_compliance::MAX_RECORD_DAYS;
    let day = value.filter(|v| rx(&DAY, r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\z").is_match(v)).and_then(|v| NaiveDate::parse_from_str(v, "%Y-%m-%d").ok());
    match day.filter(|d| *d >= first && *d <= first + Duration::days(max)) {
        Some(d) => Ok(d.to_string()),
        None => http(400, format!("valid_until must be a date (YYYY-MM-DD) within the next {max} days")),
    }
}

/// One change to the records or the scopes at a time.
async fn lock(tx: &mut PgConnection) -> Res<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(7_430_002_i64).execute(tx).await.db()?;
    Ok(())
}

/// Ends the records of the same control and kind that are in `state`.
async fn end(tx: &mut PgConnection, r: &Row, state: &str, caller: &Caller) -> Res<()> {
    sqlx::query(
        "UPDATE posture_compliance_records SET state='ended', ended_by_name=$1, ended_at=$2 \
         WHERE framework=$3 AND control_id=$4 AND kind=$5 AND state=$6 AND id<>$7",
    )
    .bind(&caller.username)
    .bind(now())
    .bind(db::s(r, "framework"))
    .bind(db::s(r, "control_id"))
    .bind(db::s(r, "kind"))
    .bind(state)
    .bind(db::s(r, "id"))
    .execute(tx)
    .await
    .db()?;
    Ok(())
}

fn audit_of(r: &Row) -> Row {
    let mut o = Map::new();
    for (to, from) in [("record_id", "id"), ("framework", "framework"), ("control", "control_id"), ("kind", "kind")] {
        o.insert(to.into(), r.get(from).cloned().unwrap_or(Value::Null));
    }
    for k in ["text", "evidence"] {
        o.insert(k.into(), json!(clip(&db::s(r, k), 500)));
    }
    o.insert("valid_until".into(), r.get("valid_until").cloned().unwrap_or(Value::Null));
    o
}

async fn record_by_id(conn: &mut PgConnection, id: &str) -> Res<Option<Row>> {
    one(conn, "SELECT * FROM posture_compliance_records WHERE id=$1", &[id]).await
}

/// Replaces the record of the same kind. An exception and "not applicable" count once another admin approved them.
async fn add_record(c: &Ctx, key: &str, control_id: &str, raw: &[u8]) -> Res<Response> {
    static KIND: OnceLock<Regex> = OnceLock::new();
    const PAT: &str = "^(owner|not_applicable|attestation|exception)$";
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let mut f = Fields::new(&o);
    let kind = f.req_str_pat("kind", PAT, rx(&KIND, r"^(owner|not_applicable|attestation|exception)\z"), None, None);
    let text = f.req_str("text", Some(1), Some(2000));
    let evidence = f.def_str("evidence", "", Some(2000));
    let until = f.opt_str("valid_until");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (Some(kind), Some(text), Some(evidence), Some(until)) = (kind, text, evidence, until) else { return Err(Fail::Unhandled) };
    let v = View::load(c, &caller, Some(key)).await?;
    let title = match v.cis.get(key) {
        // the newest scan's wording
        Some(idx) => idx.iter().rev().find_map(|i| {
            let rules = v.contents.get(&db::s(&v.runs[*i], "content_id"))?;
            rules.iter().find(|r| r.rule_id == control_id).map(|r| r.title.clone())
        }),
        None => sr_compliance::catalog().framework(key).and_then(|f| f.control(control_id)).map(|x| x.title.clone()),
    };
    let Some(title) = title else { return http(404, "control not found") };
    if !kinds(&v, key).contains(&kind.as_str()) {
        return http(400, "a CIS rule is proven by scans: it can have an owner or an exception");
    }
    let (words, evidence) = (crate::bodyv::strip(&text), crate::bodyv::strip(&evidence));
    if words.is_empty() {
        return http(400, "text must not be empty");
    }
    if kind == "owner" && words.chars().count() > 200 {
        return http(400, "an owner is a person or a team, in at most 200 characters");
    }
    if kind == "attestation" && evidence.is_empty() {
        return http(400, "an attestation needs its evidence: where can an auditor see it?");
    }
    let until = if kind == "owner" { None } else { Some(last_day(until.as_deref())?) };
    let state = if sr_compliance::NEEDS_APPROVAL.contains(&kind.as_str()) { "pending" } else { "active" };
    let id = uuid::Uuid::new_v4().to_string();
    let cols = [
        ("id", Val::S(id.clone())),
        ("framework", Val::S(key.to_string())),
        ("control_id", Val::S(control_id.to_string())),
        ("title", Val::S(clip(&title, 500))),
        ("kind", Val::S(kind)),
        ("state", Val::S(state.into())),
        ("text", Val::S(words.to_string())),
        ("evidence", Val::S(evidence.to_string())),
        ("valid_until", Val::OS(until)),
        ("created_by", Val::S(caller.user_id.clone())),
        ("created_by_name", Val::S(caller.username.clone())),
        ("created_at", Val::T(now())),
    ];
    let row: Row = cols.iter().map(|(k, v)| (k.to_string(), v.to_json())).collect();
    let mut tx = c.s.db.begin().await.db()?;
    lock(&mut tx).await?;
    let mut details = audit_of(&row);
    details.insert("state".into(), json!(state));
    audit_critical(c, &caller, "posture.compliance.record", "compliance", key, Value::Object(details)).await?;
    end(&mut tx, &row, state, &caller).await?;
    pol_db::insert(&mut tx, "posture_compliance_records", &cols).await.db()?;
    let Some(row) = record_by_id(&mut tx, &id).await? else { return Err(Fail::Unhandled) };
    tx.commit().await.db()?;
    Ok(json_response(201, &record_out(&row)))
}

/// Newest first. state=pending: what waits for a second admin. For fleet admins: it spans every framework,
/// also CIS profiles of hosts that another caller may not see.
async fn list_records(c: &Ctx) -> Res<Response> {
    let _ = deps::fleet_admin(c)?;
    let state = c.query_last("state");
    if let Some(s) = state.as_ref().filter(|s| !["pending", "active", "rejected", "ended"].contains(&s.as_str())) {
        let e = crate::bodyv::pattern_err(vec![json!("query"), json!("state")], "^(pending|active|rejected|ended)$", &json!(s));
        return Err(Fail::Validation(vec![e]));
    }
    let q = sqlx::query("SELECT * FROM posture_compliance_records WHERE $1::text IS NULL OR state=$1 ORDER BY created_at DESC, id DESC LIMIT 500");
    let rows = db::rows(&q.bind(state).fetch_all(&c.s.db).await.db()?);
    Ok(json_response(200, &json!({"items": rows.iter().map(record_out).collect::<Vec<_>>()})))
}

async fn open_record(tx: &mut PgConnection, id: &str, states: &[&str]) -> Res<Row> {
    lock(tx).await?;
    let Some(r) = record_by_id(tx, id).await? else { return http(404, "record not found") };
    let state = db::s(&r, "state");
    if !states.contains(&state.as_str()) {
        return http(409, format!("this record is already {state}"));
    }
    Ok(r)
}

async fn decide_record(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let mut f = Fields::new(&o);
    if !o.contains_key("approve") {
        f.missing("approve");
    }
    let approve = f.def_bool("approve", false);
    let note = f.def_str("note", "", Some(1000));
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (Some(approve), Some(note)) = (approve, note) else { return Err(Fail::Unhandled) };
    let mut tx = c.s.db.begin().await.db()?;
    let r = open_record(&mut tx, id, &["pending"]).await?;
    if db::s(&r, "created_by") == caller.user_id {
        return http(403, "another admin has to decide: you asked for this yourself");
    }
    if approve && db::so(&r, "valid_until").is_some_and(|d| d < today()) {
        return http(409, "its last day has passed: it has to be asked for again");
    }
    let mut details = audit_of(&r);
    details.insert("approved".into(), json!(approve));
    details.insert("note".into(), json!(clip(&note, 500)));
    details.insert("requested_by".into(), r["created_by_name"].clone());
    audit_critical(c, &caller, "posture.compliance.decide", "compliance", &db::s(&r, "framework"), Value::Object(details)).await?;
    if approve {
        end(&mut tx, &r, "active", &caller).await?;
    }
    let cols = [
        ("state", Val::S(if approve { "active" } else { "rejected" }.into())),
        ("decided_by", Val::S(caller.user_id.clone())),
        ("decided_by_name", Val::S(caller.username.clone())),
        ("decided_note", Val::S(note)),
        ("decided_at", Val::T(now())),
    ];
    pol_db::update(&mut tx, "posture_compliance_records", id, &cols, &r, false).await.db()?;
    let Some(r) = record_by_id(&mut tx, id).await? else { return Err(Fail::Unhandled) };
    tx.commit().await.db()?;
    Ok(json_response(200, &record_out(&r)))
}

/// It stops counting. It stays in the history of the control.
async fn end_record(c: &Ctx, id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let mut tx = c.s.db.begin().await.db()?;
    let r = open_record(&mut tx, id, &["pending", "active"]).await?;
    audit_critical(c, &caller, "posture.compliance.end_record", "compliance", &db::s(&r, "framework"), Value::Object(audit_of(&r))).await?;
    let cols = [("state", Val::S("ended".into())), ("ended_by_name", Val::S(caller.username.clone())), ("ended_at", Val::T(now()))];
    pol_db::update(&mut tx, "posture_compliance_records", id, &cols, &r, false).await.db()?;
    tx.commit().await.db()?;
    Ok(crate::proxies::no_content())
}

// ── snapshots ────────────────────────────────────────────────────────────────

fn snapshot_out(r: &Row) -> Row {
    let mut o = Map::new();
    for k in ["id", "framework", "label", "note", "created_by_name", "created_at"] {
        o.insert(k.into(), r.get(k).cloned().unwrap_or(Value::Null));
    }
    for k in ["controls", "counts", "score", "hosts_in_scope"] {
        o.insert(k.into(), r["summary"][k].clone());
    }
    o
}

/// For fleet admins: a snapshot names every host in scope.
async fn list_snapshots(c: &Ctx, key: &str) -> Res<Response> {
    let _ = deps::fleet_admin(c)?;
    let q = sqlx::query(
        "SELECT id,framework,label,note,summary,created_by_name,created_at FROM posture_compliance_snapshots \
         WHERE framework=$1 ORDER BY created_at DESC, id DESC LIMIT 200",
    );
    let rows = db::rows(&q.bind(key).fetch_all(&c.s.db).await.db()?);
    Ok(json_response(200, &json!({"items": rows.iter().map(snapshot_out).collect::<Vec<_>>()})))
}

async fn take_snapshot(c: &Ctx, key: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let mut f = Fields::new(&o);
    let note = f.def_str("note", "", Some(1000));
    let (Some(note), true) = (note, f.errs.is_empty()) else { return Err(Fail::Validation(f.errs)) };
    let v = View::load(c, &caller, Some(key)).await?;
    let mut d = detail(&v, key);
    let items = d.remove("items").unwrap_or(Value::Null);
    let hosts = &v.scopes[key].hosts;
    d.insert("hosts".into(), json!(hosts.iter().map(|(h, n)| json!({"host_id": h, "hostname": n})).collect::<Vec<_>>()));
    let used: Vec<&Row> = match v.cis.get(key) {
        Some(idx) => idx.iter().map(|i| &v.runs[*i]).collect(),
        None => v.runs.iter().collect(),
    };
    let scans: Vec<Value> = used
        .into_iter()
        .filter_map(|r| {
            let name = hosts.get(&db::s(r, "host_id"))?;
            Some(json!({"hostname": name, "profile": r["profile_title"], "evaluated_at": r["evaluated_at"], "sha256": r["sha256"], "fresh": fresh(r)}))
        })
        .collect();
    d.insert("scans".into(), json!(scans));
    let (id, note) = (uuid::Uuid::new_v4().to_string(), crate::bodyv::strip(&note).to_string());
    let details = json!({"snapshot_id": id, "framework": key, "counts": d["counts"], "note": clip(&note, 500)});
    let cols = [
        ("id", Val::S(id)),
        ("framework", Val::S(key.to_string())),
        ("label", Val::S(clip(&db::s(&d, "label"), 300))),
        ("note", Val::S(note)),
        ("summary", Val::J(Value::Object(d))),
        ("items", Val::J(items)),
        ("created_by", Val::S(caller.user_id.clone())),
        ("created_by_name", Val::S(caller.username.clone())),
        ("created_at", Val::T(now())),
    ];
    audit_critical(c, &caller, "posture.compliance.snapshot", "compliance", key, details).await?;
    let mut conn = c.s.db.acquire().await.db()?;
    pol_db::insert(&mut conn, "posture_compliance_snapshots", &cols).await.db()?;
    let row: Row = cols.iter().map(|(k, v)| (k.to_string(), v.to_json())).collect();
    Ok(json_response(201, &Value::Object(snapshot_out(&row))))
}

async fn get_snapshot(c: &Ctx, id: &str) -> Res<Response> {
    let _ = deps::fleet_admin(c)?;
    let mut conn = c.s.db.acquire().await.db()?;
    let Some(r) = one(&mut conn, "SELECT * FROM posture_compliance_snapshots WHERE id=$1", &[id]).await? else {
        return http(404, "snapshot not found");
    };
    let mut o = snapshot_out(&r);
    for k in ["hosts", "scans"] {
        o.insert(k.into(), r["summary"][k].clone());
    }
    o.insert("items".into(), r["items"].clone());
    Ok(json_response(200, &Value::Object(o)))
}

// ── benchmark runs ───────────────────────────────────────────────────────────

async fn list_runs(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let host_id = c.query_last("host_id");
    if let Some(h) = &host_id {
        check_str_len(h, vec![json!("query"), json!("host_id")], None, Some(36)).map_err(|e| Fail::Validation(vec![e]))?;
    }
    let host_id = host_id.filter(|h| !h.is_empty());
    let allowed = clients::visible_host_ids(&c.s, &caller).await?;
    let current: BTreeSet<String> = current_runs(c, allowed.as_ref(), false).await?.iter().map(|r| db::s(r, "id")).collect();
    let only: Option<Vec<String>> = allowed.map(|a| a.into_iter().collect());
    let sql = format!(
        "SELECT {RUN_COLS} FROM posture_benchmark_runs WHERE ($1::text[] IS NULL OR host_id = ANY($1)) AND ($2::text IS NULL OR host_id = $2) \
         ORDER BY evaluated_at DESC, hostname, profile_id, id LIMIT 500"
    );
    let rows = db::rows(&sqlx::query(&sql).bind(only).bind(host_id).fetch_all(&c.s.db).await.db()?);
    let items: Vec<Value> = rows.iter().map(|r| Value::Object(run_out(r, current.contains(&db::s(r, "id"))))).collect();
    Ok(json_response(200, &json!({"items": items})))
}

fn host_id_field(form: &multipart::Form, errs: &mut Vec<VErr>) -> Option<String> {
    let v = multipart::text_field(form, "host_id", true, errs)??;
    let loc = vec![json!("body"), json!("host_id")];
    match check_str_len(&v, loc, Some(1), Some(36)) {
        Ok(()) => Some(v),
        Err(e) => {
            errs.push(e);
            None
        }
    }
}

/// One OpenSCAP result file (XCCDF results or ARF) of one host. The same file again changes nothing.
async fn import_run(c: &Ctx, raw: &[u8]) -> Res<Response> {
    static HOST_ID: OnceLock<Regex> = OnceLock::new();
    let mut form = multipart::read_form(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let mut errs = vec![];
    let file = multipart::file_field(&mut form, "file", &mut errs);
    let host_id = host_id_field(&form, &mut errs);
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    let (Some((filename, data)), Some(host_id)) = (file, host_id) else { return Err(Fail::Unhandled) };
    let s = &c.s;
    let host = if rx(&HOST_ID, r"^[A-Za-z0-9_-]{1,36}\z").is_match(&host_id) { clients::inventory_host(s, &host_id).await? } else { None };
    let Some(host) = host else { return http(400, format!("host_id {host_id} is not an inventory host")) };
    let max = s.cfg.posture_scan_max_bytes;
    if data.len() as i64 > max {
        return http(413, format!("file exceeds POSTURE_SCAN_MAX_BYTES ({max} bytes)"));
    }
    if data.is_empty() {
        return http(400, "empty upload");
    }
    let size = data.len();
    let (sha, parsed) = tokio::task::spawn_blocking(move || {
        let rep = benchmarks::parse(data.as_slice(), scanning::now());
        (hex::encode(Sha256::digest(&data)), rep.and_then(|r| benchmarks::check_applies(&r).map(|()| r)))
    })
        .await
        .map_err(|_| Fail::Unhandled)?;
    let rep = match parsed {
        Ok(r) => r,
        Err(ReadErr::Bad(msg)) => {
            c.set_details(json!({"host_id": host_id, "sha256": sha, "reason": clip(&msg, 500)}));
            return http(400, msg);
        }
        Err(ReadErr::Unhandled) => return Err(Fail::Unhandled),
    };
    let mut tx = s.db.begin().await.db()?;
    let dup = find_run(&mut tx, &host_id, &sha).await.db()?;
    if dup.is_none() {
        let details = json!({
            "filename": clip(&filename, 200), "sha256": sha, "size": size, "benchmark": clip(&rep.benchmark_id, 200),
            "profile": clip(&rep.profile_id, 200), "reported_host": rep.target, "evaluated_at": crate::state::iso(&rep.evaluated_at),
            "counts": rep.counts()});
        audit_critical(c, &caller, "posture.compliance.import", "host", &host_id, details).await?;
    }
    let name = host.get("name").filter(|n| pyval::truthy(n)).map(pyval::py_str).unwrap_or_default();
    let id = match store(&mut tx, &rep, &host_id, &name, &sha, (&caller.user_id, &caller.username)).await {
        Ok(id) => id,
        Err(e) if db::is_unique_violation(&e) => return http(409, "the same content is being imported by another request; try again"),
        Err(e) => return Err(db::dberr(e)),
    };
    tx.commit().await.db()?;
    let mut conn = s.db.acquire().await.db()?;
    // a scan older than the five kept ones is dropped at once: answer with what was read
    let run = one(&mut conn, &format!("SELECT {RUN_COLS} FROM posture_benchmark_runs WHERE id=$1"), &[&id]).await?;
    drop(conn);
    let Some(run) = run else { return http(409, "this scan is older than the five newest ones of this host and profile, and was not kept") };
    let current = current_runs(c, Some(&BTreeSet::from([host_id])), false).await?.iter().any(|r| db::s(r, "id") == id);
    let short = |x: &str| x.split('.').next().unwrap_or("").to_lowercase();
    let mut o = run_out(&run, current);
    o.insert("duplicate".into(), json!(dup.is_some()));
    o.insert(
        "host_mismatch".into(),
        json!(!rep.target.is_empty() && short(&rep.target) != short(&name) && host.get("ip").and_then(Value::as_str) != Some(rep.target.as_str())),
    );
    Ok(json_response(201, &Value::Object(o)))
}

/// Takes back a scan that was imported for the wrong host, or whose profile no longer matters.
async fn delete_run(c: &Ctx, run_id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let mut tx = c.s.db.begin().await.db()?;
    let Some(run) = all(&mut tx, &format!("SELECT {RUN_COLS} FROM posture_benchmark_runs WHERE id=$1"), &[run_id]).await?.pop() else {
        return http(404, "scan not found");
    };
    let details = json!({
        "run_id": run["id"], "hostname": run["hostname"], "sha256": run["sha256"], "benchmark": clip(&db::s(&run, "benchmark_id"), 200),
        "profile": clip(&db::s(&run, "profile_id"), 200), "evaluated_at": run["evaluated_at"], "counts": run["counts"]});
    audit_critical(c, &caller, "posture.compliance.delete_scan", "host", &db::s(&run, "host_id"), details).await?;
    drop_runs(&mut tx, &[db::s(&run, "id")]).await.db()?;
    tx.commit().await.db()?;
    Ok(crate::proxies::no_content())
}

pub async fn handle(c: &Ctx, m: &str, t: &str, cap: &[String], raw: &[u8]) -> Option<Res<Response>> {
    Some(match (m, t.strip_prefix("/api/v1/posture/compliance")?) {
        ("GET", "/frameworks") => list_frameworks(c).await,
        ("GET", "/frameworks/{key}") => get_framework(c, &cap[0]).await,
        ("GET", "/frameworks/{key}/controls/{control_id}") => get_control(c, &cap[0], &cap[1]).await,
        ("PUT", "/frameworks/{key}/scope") => set_scope(c, &cap[0], raw).await,
        ("POST", "/frameworks/{key}/controls/{control_id}/records") => add_record(c, &cap[0], &cap[1], raw).await,
        ("GET", "/records") => list_records(c).await,
        ("POST", "/records/{record_id}/decision") => decide_record(c, &cap[0], raw).await,
        ("DELETE", "/records/{record_id}") => end_record(c, &cap[0]).await,
        ("GET", "/frameworks/{key}/snapshots") => list_snapshots(c, &cap[0]).await,
        ("POST", "/frameworks/{key}/snapshots") => take_snapshot(c, &cap[0], raw).await,
        ("GET", "/snapshots/{snapshot_id}") => get_snapshot(c, &cap[0]).await,
        ("GET", "/benchmarks") => list_runs(c).await,
        ("POST", "/benchmarks/import") => import_run(c, raw).await,
        ("DELETE", "/benchmarks/{run_id}") => delete_run(c, &cap[0]).await,
        ("GET", "/scans") => scan_api::list_scans(c).await,
        ("POST", "/scans") => scan_api::start_scans(c, raw).await,
        ("DELETE", "/scans/{scan_id}") => scan_api::cancel_scan(c, &cap[0]).await,
        ("GET", "/schedule") => scan_api::get_schedule(c).await,
        ("PUT", "/schedule") => scan_api::set_schedule(c, raw).await,
        _ => return None,
    })
}
