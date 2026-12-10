#![cfg(test)]
//! Rust half of the b1 executor diff (rust/parity/run_automation_exec_b1.sh): runs
//! automation_exec_b1_scenarios.json through the Rust executors against the same stub
//! inventory and sshd as automation_exec_b1_pyrun.py, and writes the same JSON lines to
//! B1_OUT. Lines come from Redis (`job:<run>:log`) so they are masked exactly as the runner
//! masks them. Ignored unless run with --ignored and B1_SCENARIOS set.

use super::ssh_live::live_state;
use super::{Masker, Publisher, RunRequest};
use crate::pyval::{dumps_db, loads};
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

async fn http(s: &crate::state::S, method: &str, path: &str, body: Option<&Value>) -> Value {
    let url = format!("{}{}", env("INVENTORY_SERVICE_URL"), path);
    let rq = if method == "POST" { s.http.post(url) } else { s.http.get(url) };
    let rq = match body {
        Some(b) => rq.header("Content-Type", "application/json").body(dumps_db(b)),
        None => rq,
    };
    let r = rq.send().await.unwrap();
    loads(&r.bytes().await.unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn b1_executors() {
    let path = env("B1_SCENARIOS");
    if path.is_empty() {
        eprintln!("B1_SCENARIOS not set: skipped");
        return;
    }
    let raw = std::fs::read_to_string(&path).unwrap();
    let key = std::fs::read_to_string(env("B1_KEYFILE")).unwrap();
    let key_json = serde_json::to_string(&key).unwrap();
    let key_esc = &key_json[1..key_json.len() - 1];
    let only = env("B1_ONLY");
    let s = live_state(&env("SSH_KNOWN_HOSTS_PATH"));
    let mut out = String::new();
    let names: Vec<String> = serde_json::from_str::<Value>(&raw).unwrap()["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap().to_string())
        .collect();
    for name in names {
        if !only.is_empty() && name != only {
            continue;
        }
        let token = format!("b1rs-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let text = raw
            .replace("@SSHD@", &env("B1_SSHD"))
            .replace("@PASS@", &env("B1_PASS"))
            .replace("@KEY@", key_esc)
            .replace("@TOKEN@", &token);
        let doc: Value = serde_json::from_str(&text).unwrap();
        let sc = doc["scenarios"].as_array().unwrap().iter().find(|x| x["name"] == json!(name)).unwrap().clone();
        http(&s, "POST", "/__scenario", Some(&doc["inventory"])).await;

        let run_id = uuid::Uuid::new_v4().to_string();
        let lines: Arc<Mutex<Vec<String>>> = Default::default();
        let publish = Publisher::for_run(s.clone(), &run_id, Masker::new(), vec![]);
        let client = redis::Client::open(env("REDIS_URL")).unwrap();
        let mut ps = client.get_async_pubsub().await.unwrap();
        ps.subscribe(format!("job:{run_id}:log")).await.unwrap();
        let l2 = lines.clone();
        let sub = tokio::spawn(async move {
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
        });
        let r = &sc["request"];
        let req = RunRequest {
            action_type: sc["executor"].as_str().unwrap().into(),
            target_host_ids: r["target_host_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect(),
            credential_id: r["credential_id"].as_str().map(String::from),
            params: r["params"].as_object().cloned().unwrap_or_default(),
            triggered_by: r["triggered_by"].as_str().map(String::from),
        };
        let ex = s.registry().get(sc["executor"].as_str().unwrap()).expect("executor");
        let res = ex.execute(&s, &req, &publish).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        sub.abort();
        let mut rec = Map::new();
        rec.insert("name".into(), json!(name));
        rec.insert("token".into(), json!(token));
        rec.insert("lines".into(), json!(lines.lock().unwrap().clone()));
        match res {
            Ok(r) => {
                rec.insert(
                    "result".into(),
                    json!({"ok": r.ok, "output": publish.mask(&r.output), "exit_code": r.exit_code, "details": r.details}),
                );
            }
            Err(e) => {
                rec.insert("exc".into(), json!(["", publish.mask(&e.0)]));
            }
        }
        rec.insert("inv".into(), http(&s, "GET", "/__log", None).await);
        out.push_str(&dumps_db(&Value::Object(rec)));
        out.push('\n');
    }
    std::fs::write(env("B1_OUT"), out).unwrap();
}
