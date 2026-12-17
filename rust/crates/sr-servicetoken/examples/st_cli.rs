//! Test driver for rust/parity/servicetoken_cross.py: one JSON request on
//! stdin, one JSON answer on stdout. `st_cli <command> < request.json`.
use http::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{json, Value};
use sr_servicetoken as st;
use std::{collections::BTreeMap, io::Read};

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn strs(v: &Value) -> Vec<&str> {
    v.as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}
fn keys(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(k, x)| (k.clone(), x.as_str().unwrap_or("").to_string()))
                .collect()
        })
        .unwrap_or_default()
}
fn now_of(v: &Value) -> u64 {
    v["now"].as_u64().unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    })
}
fn res<E: std::fmt::Display>(r: Result<Value, E>) -> Value {
    match r {
        Ok(v) => json!({ "ok": true, "value": v }),
        Err(e) => json!({ "ok": false, "error": e.to_string() }),
    }
}

fn main() {
    let cmd = std::env::args().nth(1).unwrap_or_default();
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf).unwrap();
    let r: Value = serde_json::from_str(&buf).unwrap_or(json!({}));
    let out = match cmd.as_str() {
        "hs-mint" => res(st::mint(
            s(&r, "issuer"),
            s(&r, "audience"),
            s(&r, "secret"),
            r["ttl"].as_u64().unwrap_or(60),
            r["subject"].as_str(),
        )
        .map(Value::from)),
        "hs-verify" => res(
            st::verify(s(&r, "token"), s(&r, "audience"), s(&r, "secret"))
                .map(|c| json!({"iss": c.iss, "sub": c.sub})),
        ),
        "signed-mint" => {
            let claims: Vec<(&str, Value)> = r["claims"]
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.as_str(), v.clone())).collect())
                .unwrap_or_default();
            res(st::signed::mint_signed_at(
                s(&r, "issuer"),
                s(&r, "audience"),
                s(&r, "key"),
                r["subject"].as_str(),
                r["ttl"].as_u64().unwrap_or(60),
                &claims,
                now_of(&r),
            )
            .map(Value::from))
        }
        "signed-verify" => res(st::signed::verify_signed_at(
            s(&r, "token"),
            &strs(&r["audiences"]),
            &keys(&r["keys"]),
            &strs(&r["allowed"]),
            now_of(&r),
        )
        .map(Value::Object)),
        "gateway-mint" => {
            let hs: Vec<(&str, &str)> = r["headers"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.as_str(), v.as_str().unwrap_or("")))
                        .collect()
                })
                .unwrap_or_default();
            res(
                st::gateway::gateway_identity_header(s(&r, "service"), &hs, s(&r, "key"), s(&r, "method"), s(&r, "path"))
                    .map(|o| json!(o.map(|(_, t)| t))),
            )
        }
        "gateway-apply" => {
            let mut h = HeaderMap::new();
            for p in r["headers"].as_array().unwrap_or(&vec![]) {
                let (k, v) = (p[0].as_str().unwrap_or(""), p[1].as_str().unwrap_or(""));
                let bytes: Vec<u8> = v.chars().map(|c| c as u32 as u8).collect();
                h.append(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_bytes(&bytes).unwrap(),
                );
            }
            match st::gateway::apply_at(&mut h, s(&r, "service"), s(&r, "pub"), s(&r, "method"), s(&r, "path"), now_of(&r)) {
                Ok(dropped) => {
                    let mut hs: Vec<(String, String)> = h
                        .iter()
                        .map(|(k, v)| {
                            (
                                k.to_string(),
                                v.as_bytes().iter().map(|b| *b as char).collect(),
                            )
                        })
                        .collect();
                    hs.sort();
                    json!({"ok": true, "headers": hs, "dropped": dropped})
                }
                Err(e) => json!({"ok": false, "status": e.status, "detail": e.detail}),
            }
        }
        "read" => match st::reader::user_or_caller(
            s(&r, "service"),
            &strs(&r["allowed"]),
            &keys(&r["keys"]),
            &strs(&r["extra"]),
            r["user"].as_str(),
            r["token"].as_str(),
        ) {
            Ok(w) => json!({"ok": true, "who": w}),
            Err(e) => json!({"ok": false, "status": e.status, "detail": e.detail}),
        },
        _ => json!({"ok": false, "error": "unknown command"}),
    };
    println!("{out}");
}
