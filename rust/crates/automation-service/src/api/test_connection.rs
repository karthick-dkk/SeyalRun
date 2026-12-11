//! app/api/test_connection.py: a synchronous Ansible-ping connectivity check, deliberately NOT
//! routed through the job-run pipeline (no run row, no Redis streaming, nothing in Recent
//! Runs). A quick pass/fail belongs in the dialog that asked for it.
//!
//! Deliberate difference: Python interpolates `host_id` / `credential_id` raw into inventory's
//! internal URL paths (so `?`, `#`, `/` and `..` in them change which route is called); here
//! each is one percent-encoded path segment.

use crate::approval::seg;
use crate::deps::Deps;
use crate::exec::{ansible::run_ansible_playbook, Publisher};
use crate::fapi::{json_response, model_input_error, read_body, Body_, Fail, Fields, Res};
use crate::pyval::{loads, py_str, truthy};
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Value};
use std::time::Duration;

/// The fixed "targets" group matches build_inventory()'s all.children.targets.hosts.
pub const PING_PLAYBOOK: &str = "- name: SeyalRun connectivity test
  hosts: targets
  gather_facts: false
  tasks:
    - name: ping
      ansible.builtin.ping:
";
const TIMEOUT: Duration = Duration::from_secs(20);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// `TestConnectionResult` (the response_model).
fn result(ok: bool, output: impl Into<String>, exit_code: Option<i64>) -> Res<Response> {
    Ok(json_response(
        200,
        &json!({"ok": ok, "output": output.into(), "exit_code": exit_code}),
    ))
}

/// An httpx call that raised, or `.json()` on a body that is not JSON: unhandled in Python.
fn unhandled<E>(_: E) -> Fail {
    Fail::Unhandled
}

async fn get(
    c: &Ctx,
    path: &str,
    query: Option<(&str, &str)>,
    caller: bool,
    tok: &str,
) -> Res<(u16, axum::body::Bytes)> {
    let mut rq = c
        .s
        .http
        .get(format!("{}{path}", c.s.cfg.inventory_service_url))
        .header("X-Service-Token", tok)
        .timeout(HTTP_TIMEOUT);
    if let Some(q) = query {
        rq = rq.query(&[q]);
    }
    if caller {
        for (k, v) in c.s.caller_headers(None) {
            rq = rq.header(k, v);
        }
    }
    let r = rq.send().await.map_err(unhandled)?;
    let status = r.status().as_u16();
    let b = r.bytes().await.map_err(unhandled)?;
    Ok((status, b))
}

/// `rr.json()[0]["id"]`: anything but a list whose first item is a dict with "id" raises.
/// One id as one percent-encoded path segment, or None for "." / "..": a URL parser resolves
/// those (and their %2e spellings) as dot segments, so no encoding can keep them in place.
fn id_seg(id: &str) -> Option<String> {
    (id != "." && id != "..").then(|| seg(id))
}

fn host_path(id: &str) -> Option<String> {
    id_seg(id).map(|s| format!("/api/v1/internal/hosts/{s}"))
}

fn secret_path(id: &str) -> Option<String> {
    id_seg(id).map(|s| format!("/api/v1/internal/credentials/{s}/secret"))
}

fn first_id(v: &Value) -> Res<Value> {
    match v {
        Value::Array(a) => match a.first() {
            Some(Value::Object(m)) => m.get("id").cloned().ok_or(Fail::Unhandled),
            _ => Err(Fail::Unhandled),
        },
        _ => Err(Fail::Unhandled),
    }
}

pub async fn test_connection(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    let mut parsed = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let host_id = f.req_str("host_id", None, None);
        let credential_id = f.opt_str("credential_id");
        if f.errs.is_empty() {
            parsed = host_id.zip(credential_id);
        }
        d.errs.extend(f.errs);
    }
    d.finish()?;
    let (host_id, credential_id) = parsed.ok_or(Fail::Unhandled)?;

    let tok = c.s.token("inventory-service");
    // "." / "..": Python's URL resolves them to a route that is not the host's (inventory then
    // answers 404); refused here without a call, with the answer a 404 gives.
    let Some(path) = host_path(&host_id) else {
        return result(false, "host lookup failed: 404", None);
    };
    let (st, b) = get(c, &path, None, false, &tok).await?;
    if st != 200 {
        return result(false, format!("host lookup failed: {st}"), None);
    }
    let host = loads(&b).map_err(unhandled)?;

    let mut cred_id = credential_id.filter(|s| !s.is_empty());
    if cred_id.is_none() {
        let (st, b) = get(
            c,
            "/api/v1/credentials",
            Some(("host_id", &host_id)),
            true,
            &tok,
        )
        .await?;
        if st == 200 {
            let list = loads(&b).map_err(unhandled)?;
            if truthy(&list) {
                // is_default-ordered: the first is the host's default credential.
                let id = first_id(&list)?;
                cred_id = truthy(&id).then(|| py_str(&id));
            }
        }
    }
    let Some(cred_id) = cred_id else {
        return result(false, "no credential available to connect", None);
    };
    let Some(path) = secret_path(&cred_id) else {
        return result(false, "credential secret lookup failed", None);
    };
    let (st, b) = get(c, &path, None, true, &tok).await?;
    if st != 200 {
        return result(false, "credential secret lookup failed", None);
    }
    let cred = loads(&b).map_err(unhandled)?;
    let cred = (!cred.is_null()).then_some(cred);

    let publish = Publisher::collecting();
    let run = run_ansible_playbook(
        vec![(host, cred, None)],
        PING_PLAYBOOK,
        &publish,
        None,
        false,
        None,
        &c.s,
    );
    match tokio::time::timeout(TIMEOUT, run).await {
        Ok(Ok(r)) => result(r.ok, publish.collected().join("\n"), r.exit_code),
        // Python lets an exception of run_ansible_playbook escape: a plain 500.
        Ok(Err(e)) => {
            eprintln!("test-connection: run_ansible_playbook failed: {e}");
            Err(Fail::Unhandled)
        }
        Err(_) => result(
            false,
            format!(
                "{}\n[timeout] connection test exceeded 20s",
                publish.collected().join("\n")
            ),
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_credential_id_shapes() {
        assert_eq!(first_id(&json!([{"id": "c1"}, {"id": "c2"}])).unwrap(), json!("c1"));
        assert_eq!(first_id(&json!([{"id": 5}])).unwrap(), json!(5));
        for bad in [json!([{"x": 1}]), json!(["c1"]), json!([[1]]), json!({"0": {"id": "c"}}), json!("ab"), json!(3)] {
            assert!(matches!(first_id(&bad), Err(Fail::Unhandled)), "{bad}");
        }
    }

    /// What the request line would carry: the joined URL as the HTTP client parses it.
    fn sent(path: &str) -> String {
        let u = reqwest::Url::parse(&format!("http://inventory:8102{path}")).unwrap();
        format!("{}{}", u.path(), u.query().map(|q| format!("?{q}")).unwrap_or_default())
    }

    #[test]
    fn hostile_ids_stay_one_segment() {
        for (id, want) in [
            ("a/../b", "/api/v1/internal/hosts/a%2F..%2Fb"),
            ("x?y", "/api/v1/internal/hosts/x%3Fy"),
            ("x#y", "/api/v1/internal/hosts/x%23y"),
            ("%2e%2e", "/api/v1/internal/hosts/%252e%252e"),
            ("../credentials/c1/secret", "/api/v1/internal/hosts/..%2Fcredentials%2Fc1%2Fsecret"),
            ("h 1", "/api/v1/internal/hosts/h%201"),
            ("...", "/api/v1/internal/hosts/..."),
            ("h-ok.example", "/api/v1/internal/hosts/h-ok.example"),
        ] {
            assert_eq!(sent(&host_path(id).unwrap()), want, "{id}");
        }
        assert_eq!(sent(&secret_path("c/../x").unwrap()), "/api/v1/internal/credentials/c%2F..%2Fx/secret");
        for id in [".", ".."] {
            assert!(host_path(id).is_none() && secret_path(id).is_none(), "{id}");
        }
    }

    #[test]
    fn playbook_is_python_literal() {
        assert_eq!(
            PING_PLAYBOOK,
            "- name: SeyalRun connectivity test\n  hosts: targets\n  gather_facts: false\n  tasks:\n    - name: ping\n      ansible.builtin.ping:\n"
        );
    }
}
