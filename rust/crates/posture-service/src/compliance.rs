//! Port of app/compliance_engine.py and app/api/compliance.py (4.3): benchmark imports, framework
//! status, the scope of a framework. What a status means is in sr-compliance and docs/COMPLIANCE.md.

use crate::benchmarks::{self, ReadErr, Report};
use crate::bodyv::{model_obj, FieldsExt};
use crate::db::{self, Dbx, Val};
use crate::deps::{self, Caller};
use crate::fapi::{check_str_len, http, json_response, Fail, Fields, Res, VErr};
use crate::patchutil::audit_critical;
use crate::policy_engine::pol_db::{self, all, now, one, ts};
use crate::pystr::clip;
use crate::scanning::{self, multipart};
use crate::{clients, pyval, Ctx};
use axum::response::Response;
use chrono::Duration;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

type Row = Map<String, Value>;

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
    sqlx::query("DELETE FROM posture_benchmark_runs WHERE id = ANY($1)").bind(ids).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM posture_benchmark_contents WHERE id NOT IN (SELECT content_id FROM posture_benchmark_runs)").execute(&mut *tx).await?;
    Ok(())
}

pub async fn forget_host(tx: &mut PgConnection, host_id: &str) -> Result<usize, sqlx::Error> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_benchmark_runs WHERE host_id=$1").bind(host_id).fetch_all(&mut *tx).await?;
    drop_runs(tx, &ids).await?;
    Ok(ids.len())
}

async fn find_run(conn: &mut PgConnection, host_id: &str, sha: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM posture_benchmark_runs WHERE host_id=$1 AND sha256=$2").bind(host_id).bind(sha).fetch_optional(conn).await
}

/// Serialised, so two imports cannot both create one content row. Returns the run's id.
async fn store(tx: &mut PgConnection, rep: &Report, host_id: &str, hostname: &str, sha: &str, caller: &Caller) -> Result<String, sqlx::Error> {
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
        ("imported_by", s(&caller.user_id)),
        ("imported_by_name", s(&caller.username)),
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
    assessed: usize,
    failing: usize,
}

impl Status {
    fn put(&self, o: &mut Map<String, Value>) {
        o.insert("status".into(), json!(self.status));
        o.insert("hosts_assessed".into(), json!(self.assessed));
        o.insert("hosts_failing".into(), json!(self.failing));
    }
}

fn status_of(coverage: &str, hosts: Option<&BTreeMap<&str, Vec<Hit>>>, scope: &Scope) -> Status {
    let states: Vec<&str> = hosts
        .into_iter()
        .flat_map(|h| h.values())
        .map(|hits| sr_compliance::host_status(&hits.iter().map(|x| x.result).collect::<Vec<_>>(), hits.iter().all(|x| x.fresh)))
        .collect();
    Status {
        status: sr_compliance::control_status(coverage, &states, scope.hosts.len()),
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
        Ok(View { runs, cis, scopes, contents })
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
            return per.iter().map(|(id, hosts)| (*id, status_of("full", Some(hosts), scope))).collect();
        }
        let Some(f) = sr_compliance::catalog().framework(key) else { return vec![] };
        f.controls.iter().map(|c| (c.id.as_str(), status_of(&c.coverage, per.get(c.id.as_str()), scope))).collect()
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
    let out = tokio::task::block_in_place(|| {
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
            items.push((order, o));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0)); // stable: rule-id order within a section
        let mut out = v.summary(key, &states);
        out.insert("items".into(), Value::Array(items.into_iter().map(|(_, o)| Value::Object(o)).collect()));
        out
    });
    Ok(json_response(200, &Value::Object(out)))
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
    status_of(coverage, Some(hosts), scope).put(&mut o);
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
    let mut before: Vec<String> =
        sqlx::query_scalar("SELECT group_id FROM posture_compliance_scopes WHERE framework=$1").bind(key).fetch_all(&mut *tx).await.db()?;
    before.sort();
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
         ORDER BY evaluated_at DESC, id LIMIT 500"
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
    let (sha, parsed) = tokio::task::spawn_blocking(move || (hex::encode(Sha256::digest(&data)), benchmarks::parse(data.as_slice(), scanning::now())))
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
    let id = match store(&mut tx, &rep, &host_id, &name, &sha, &caller).await {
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
        ("GET", "/benchmarks") => list_runs(c).await,
        ("POST", "/benchmarks/import") => import_run(c, raw).await,
        ("DELETE", "/benchmarks/{run_id}") => delete_run(c, &cap[0]).await,
        _ => return None,
    })
}
