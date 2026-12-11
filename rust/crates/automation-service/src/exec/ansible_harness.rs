//! The Rust half of the b2 executor diff (rust/parity/run_automation_exec_b2.sh): runs the
//! scenarios of automation_exec_b2_scenarios.json through the Rust executors against the same
//! stub inventory and stub binaries as automation_exec_b2_pyrun.py, and records the same JSON.
//! Lines are taken from Redis (`job:<run>:log`) so they are masked exactly as the runner
//! masks them. Ignored unless run with --ignored and B2_SCENARIOS set.

use super::{Executor, Masker, Publisher, RunRequest};
use crate::pyval::{dumps_db, loads};
use crate::state::{AppState, Cfg, S};
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

pub(crate) fn test_state() -> S {
    test_state_with("")
}

/// A state whose `ssh_known_hosts_path` is `known_hosts` (a scenario's own setting).
pub(crate) fn test_state_with(known_hosts: &str) -> S {
    let cfg = Cfg {
        service_jwt_secret: env("SERVICE_JWT_SECRET"),
        gateway_signing_pub: String::new(),
        automation_signing_key: env("AUTOMATION_SIGNING_KEY"),
        caller_pubs: Default::default(),
        identity_service_url: env("IDENTITY_SERVICE_URL"),
        inventory_service_url: env("INVENTORY_SERVICE_URL"),
        recording_service_url: String::new(),
        redis_url: env("REDIS_URL"),
        job_exec_timeout_seconds: 3600,
        max_output_lines: 500,
        ssh_known_hosts_path: known_hosts.to_string(),
        es_url: String::new(),
        es_index_prefix: "seyalrun".into(),
    };
    let db_url = std::env::var("B2_DB_URL").unwrap_or_else(|_| "postgres://x:x@127.0.0.1:1/x".into());
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy(&db_url)
        .expect("lazy pool");
    let s: S = Arc::new(AppState::new(pool, cfg));
    let _ = s.executors.set(super::Registry::builtin());
    s
}

fn stub_records() -> Vec<Value> {
    std::fs::read_to_string(env("B2_STUB_LOG"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| loads(l.as_bytes()).ok())
        .collect()
}

fn alive(pid: i64) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(t) => t
            .rsplit_once(')')
            .and_then(|(_, r)| r.split_whitespace().next())
            .is_some_and(|st| st != "Z"),
        Err(_) => false,
    }
}

fn tmpdirs(recs: &[Value]) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for r in recs {
        let stub = r["stub"].as_str().unwrap_or("");
        if (stub == "ansible-playbook" || stub == "salt-ssh") && r["cwd"].is_string() {
            out.insert(r["cwd"].as_str().unwrap().to_string());
        }
        if stub == "ansible-vault" {
            if let Some(h) = r["env"]["HOME"].as_str() {
                out.insert(h.to_string());
            }
        }
        if stub == "ssh-agent" {
            if let Some(a) = r["argv"].as_array().and_then(|a| a.last()).and_then(|v| v.as_str()) {
                out.insert(
                    std::path::Path::new(a)
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                );
            }
        }
    }
    out.into_iter().collect()
}

async fn http(s: &S, method: &str, path: &str, body: Option<&Value>) -> Value {
    let url = format!("{}{}", env("B2_INV"), path);
    let rb = if method == "POST" {
        s.http
            .post(url)
            .body(body.map(dumps_db).unwrap_or_default())
    } else {
        s.http.get(url)
    };
    let b = rb.send().await.expect("stub server").bytes().await.expect("body");
    loads(&b).expect("json")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn b2_harness() {
    let Ok(path) = std::env::var("B2_SCENARIOS") else {
        return;
    };
    let scenarios = loads(&std::fs::read(&path).unwrap()).unwrap();
    let only = env("B2_ONLY");
    let base_state = test_state();
    let base_path = env("PATH");
    let mut out = String::new();
    for sc in scenarios.as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        if !only.is_empty() && only != name {
            continue;
        }
        if sc.get("rust_skip").is_some() {
            continue;
        }
        let s = match sc["known_hosts"].as_str() {
            Some(k) => test_state_with(k),
            None => base_state.clone(),
        };
        std::fs::write(format!("{}/current.json", env("B2_STUB_DIR")), dumps_db(sc)).unwrap();
        http(&s, "POST", "/__scenario", Some(sc.get("inventory").unwrap_or(&json!({})))).await;
        std::fs::write(env("B2_STUB_LOG"), "").unwrap();
        std::env::set_var("PATH", sc["path"].as_str().unwrap_or(&base_path));

        let direct = sc["executor"] == "run_ansible_playbook";
        let run_id = uuid::Uuid::new_v4().to_string();
        let lines: Arc<Mutex<Vec<String>>> = Default::default();
        let publish = if direct {
            Publisher::collecting()
        } else {
            Publisher::for_run(s.clone(), &run_id, Masker::new(), vec![])
        };
        let sub = if direct {
            None
        } else {
            let client = redis::Client::open(env("REDIS_URL")).unwrap();
            let mut ps = client.get_async_pubsub().await.unwrap();
            ps.subscribe(format!("job:{run_id}:log")).await.unwrap();
            let l2 = lines.clone();
            Some(tokio::spawn(async move {
                use futures_util::StreamExt;
                let mut st = ps.into_on_message();
                while let Some(m) = st.next().await {
                    let payload: String = m.get_payload().unwrap_or_default();
                    if let Ok(v) = loads(payload.as_bytes()) {
                        if let Some(l) = v["line"].as_str() {
                            l2.lock().unwrap().push(l.to_string());
                        }
                    }
                }
            }))
        };

        let fut: std::pin::Pin<Box<dyn std::future::Future<Output = Result<super::RunResult, super::ExecError>> + Send>> =
            if direct {
                let d = &sc["direct"];
                let hosts: Vec<super::ansible::HostTriple> = d["hosts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| {
                        let o = |v: &Value| if v.is_null() { None } else { Some(v.clone()) };
                        (t[0].clone(), o(&t[1]), o(&t[2]))
                    })
                    .collect();
                let pb = d["playbook"].as_str().unwrap().to_string();
                let (s2, p2) = (s.clone(), publish.clone());
                Box::pin(async move { super::ansible::run_ansible_playbook(hosts, &pb, &p2, None, false, None, &s2).await })
            } else {
                let r = &sc["request"];
                let req = RunRequest {
                    action_type: sc["executor"].as_str().unwrap().into(),
                    target_host_ids: r["target_host_ids"]
                        .as_array()
                        .map(|a| a.iter().map(crate::pyval::py_str).collect())
                        .unwrap_or_default(),
                    credential_id: r["credential_id"].as_str().map(String::from),
                    params: match &r["params"] {
                        Value::Object(m) => m.clone(),
                        _ => Map::new(),
                    },
                    triggered_by: r["triggered_by"].as_str().map(String::from),
                };
                let ex: Arc<dyn Executor> = s.registry().get(&req.action_type).expect("executor");
                let (s2, p2) = (s.clone(), publish.clone());
                Box::pin(async move { ex.execute(&s2, &req, &p2).await })
            };

        let mut rec = Map::new();
        rec.insert("name".into(), json!(name));
        if sc.get("cancel").is_some() {
            let h = tokio::spawn(fut);
            let end = Instant::now() + Duration::from_secs(30);
            let mut saw = false;
            while Instant::now() < end {
                if stub_records().iter().any(|r| r["event"] == "running") {
                    saw = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            rec.insert("saw_running".into(), json!(saw));
            h.abort();
            match h.await {
                Err(e) if e.is_cancelled() => rec.insert("result".into(), json!("cancelled")),
                _ => rec.insert("result".into(), json!("not cancelled")),
            };
            tokio::time::sleep(Duration::from_secs(7)).await;
        } else {
            match fut.await {
                Ok(res) => {
                    let output = if direct { res.output.clone() } else { publish.mask(&res.output) };
                    rec.insert(
                        "result".into(),
                        json!({"ok": res.ok, "output": output, "exit_code": res.exit_code,
                               "details": Value::Object(res.details)}),
                    );
                }
                Err(e) => {
                    let t = format!("[error] {e}");
                    rec.insert("error".into(), json!(if direct { t } else { publish.mask(&t) }));
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if let Some(h) = sub {
            tokio::time::sleep(Duration::from_millis(200)).await;
            h.abort();
        }
        let recs = stub_records();
        let got_lines = if direct {
            publish.collected()
        } else {
            lines.lock().unwrap().clone()
        };
        rec.insert("lines".into(), json!(got_lines));
        rec.insert("http".into(), http(&s, "GET", "/__log", None).await);
        let mut pids = std::collections::BTreeMap::new();
        for r in &recs {
            if let (Some(st), Some(pid)) = (r["stub"].as_str(), r["pid"].as_i64()) {
                if r.get("event").is_none() {
                    pids.entry(st.to_string()).or_insert(pid);
                }
            }
            if let Some(g) = r["grandchild"].as_i64() {
                pids.insert("grandchild".into(), g);
            }
        }
        let alive_m: Map<String, Value> = pids.iter().map(|(k, p)| (k.clone(), json!(alive(*p)))).collect();
        rec.insert("stubs".into(), Value::Array(recs.clone()));
        rec.insert("alive".into(), Value::Object(alive_m));
        let te: Vec<Value> = tmpdirs(&recs)
            .iter()
            .map(|t| json!(std::path::Path::new(t).exists()))
            .collect();
        rec.insert("tmp_exists".into(), Value::Array(te));
        std::env::set_var("PATH", &base_path);
        out.push_str(&dumps_db(&Value::Object(rec)));
        out.push('\n');
        eprintln!("rs {name}");
    }
    std::fs::write(env("B2_OUT"), out).unwrap();
}
