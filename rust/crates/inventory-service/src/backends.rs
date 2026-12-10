//! libs/securelog/backends.py: the connection tests and the Elasticsearch / S3 write backends.

use crate::pyval;
use crate::state::err_name;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::time::{Duration, Instant};

const SELF_SIGNED_HINT: &str = "  — this ES uses a self-signed certificate; uncheck 'Verify TLS' to allow it.";

fn client(verify: bool, timeout: Duration) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(!verify)
        .timeout(timeout)
        .build()
}

fn ms(t: Instant) -> i64 {
    (t.elapsed().as_secs_f64() * 1000.0) as i64
}

/// `str(exc)` for the failures an httpx call raises, as close as the library's wording allows.
fn http_error_text(e: &reqwest::Error) -> String {
    let chain = {
        let mut s = String::new();
        let mut cur: Option<&dyn std::error::Error> = Some(e);
        while let Some(x) = cur {
            s.push_str(&x.to_string());
            s.push(' ');
            cur = x.source();
        }
        s
    };
    if chain.to_lowercase().contains("certificate") {
        return "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1000)".into();
    }
    match err_name(e) {
        "ConnectError" => "All connection attempts failed".into(),
        _ => String::new(),
    }
}

pub async fn test_elasticsearch(es_url: &str, api_key: &str, verify: bool) -> Value {
    if es_url.is_empty() {
        return json!({"ok": false, "latency_ms": 0, "error": "es_url is empty"});
    }
    let start = Instant::now();
    let Ok(c) = client(verify, Duration::from_secs(6)) else {
        return json!({"ok": false, "latency_ms": ms(start), "error": ""});
    };
    let mut req = c.get(es_url.trim_end_matches('/'));
    if !api_key.is_empty() {
        req = req.header("Authorization", format!("ApiKey {api_key}"));
    }
    match req.send().await {
        Ok(r) => {
            let latency = ms(start);
            let note = if verify { "" } else { "(TLS certificate NOT verified)" };
            if r.status().as_u16() < 400 {
                json!({"ok": true, "latency_ms": latency, "error": "", "note": note})
            } else {
                json!({"ok": false, "latency_ms": latency, "error": format!("HTTP {}", r.status().as_u16())})
            }
        }
        Err(e) => {
            let mut msg = http_error_text(&e);
            if verify && msg.contains("CERTIFICATE_VERIFY_FAILED") {
                msg.push_str(SELF_SIGNED_HINT);
            }
            json!({"ok": false, "latency_ms": ms(start), "error": msg})
        }
    }
}

/// What boto3's `put_object` needs: bucket, key, credentials, region, endpoint.
pub struct S3Cfg {
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub endpoint_url: String,
}

impl S3Cfg {
    pub fn from_value(cfg: &Map<String, Value>) -> S3Cfg {
        let s = |k: &str| match cfg.get(k) {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        S3Cfg {
            bucket: s("s3_bucket"),
            region: s("s3_region"),
            access_key_id: s("s3_access_key_id"),
            secret_access_key: s("s3_secret_access_key"),
            endpoint_url: s("s3_endpoint_url"),
        }
    }
    fn bucket_creds(&self) -> Result<(Bucket, Credentials), String> {
        let region = if self.region.is_empty() { "us-east-1" } else { self.region.as_str() };
        let (endpoint, style) = if self.endpoint_url.is_empty() {
            (format!("https://s3.{region}.amazonaws.com"), UrlStyle::VirtualHost)
        } else {
            (self.endpoint_url.clone(), UrlStyle::Path)
        };
        let b = Bucket::new(
            endpoint.parse().map_err(|_| format!("Invalid endpoint: {endpoint}"))?,
            style,
            self.bucket.clone(),
            region.to_string(),
        )
        .map_err(|e| e.to_string())?;
        Ok((b, Credentials::new(self.access_key_id.clone(), self.secret_access_key.clone())))
    }

    pub async fn put(&self, http: &reqwest::Client, key: &str, body: Vec<u8>) -> Result<(), String> {
        let (b, c) = self.bucket_creds()?;
        let url = b.put_object(Some(&c), key).sign(Duration::from_secs(300));
        let shown = url.as_str().split('?').next().unwrap_or("").to_string();
        let r = http.put(url).body(body).send().await.map_err(|e| {
            if e.is_connect() || e.is_timeout() {
                format!("Could not connect to the endpoint URL: \"{shown}\"")
            } else {
                e.without_url().to_string()
            }
        })?;
        check_s3(r, "PutObject").await
    }

    async fn delete(&self, http: &reqwest::Client, key: &str) -> Result<(), String> {
        let (b, c) = self.bucket_creds()?;
        let url = b.delete_object(Some(&c), key).sign(Duration::from_secs(300));
        let r = http.delete(url).send().await.map_err(|e| e.without_url().to_string())?;
        check_s3(r, "DeleteObject").await
    }
}

/// botocore's ClientError text for a non-2xx answer.
async fn check_s3(r: reqwest::Response, op: &str) -> Result<(), String> {
    let status = r.status();
    if status.is_success() {
        return Ok(());
    }
    let body = r.text().await.unwrap_or_default();
    let tag = |t: &str| -> Option<String> {
        let (open, close) = (format!("<{t}>"), format!("</{t}>"));
        let a = body.find(&open)? + open.len();
        let b = body[a..].find(&close)? + a;
        Some(body[a..b].to_string())
    };
    let code = tag("Code").unwrap_or_else(|| status.as_u16().to_string());
    let msg = tag("Message").unwrap_or_else(|| status.canonical_reason().unwrap_or("").to_string());
    Err(format!("An error occurred ({code}) when calling the {op} operation: {msg}"))
}

pub async fn test_s3(http: &reqwest::Client, cfg: &Map<String, Value>) -> Value {
    let c = S3Cfg::from_value(cfg);
    if c.bucket.is_empty() {
        return json!({"ok": false, "latency_ms": 0, "error": "s3_bucket is empty"});
    }
    let start = Instant::now();
    let key = "logs/.seyalrun-connection-test";
    let run = async {
        c.put(http, key, b"seyalrun-connection-test".to_vec()).await?;
        let _ = c.delete(http, key).await;
        Ok::<(), String>(())
    };
    match tokio::time::timeout(Duration::from_secs(8), run).await {
        Err(_) => json!({"ok": false, "latency_ms": ms(start), "error": ""}),
        Ok(Ok(())) => json!({"ok": true, "latency_ms": ms(start), "error": ""}),
        Ok(Err(mut msg)) => {
            let low = msg.to_lowercase();
            if msg.contains("403") || low.contains("accessdenied") || low.contains("forbidden") {
                msg.push_str(&format!("  — the key needs s3:PutObject on arn:aws:s3:::{}/*  (not just bucket-level perms).", c.bucket));
            } else if msg.contains("301") || low.contains("permanentredirect") || low.contains("authorizationheadermalformed") {
                msg.push_str("  — the bucket is in a different region; set Region to the bucket's actual region.");
            }
            json!({"ok": false, "latency_ms": ms(start), "error": msg})
        }
    }
}

/// `ElasticsearchBackend.write_batch`.
pub async fn es_write(cfg: &Map<String, Value>, entries: &[Value]) -> Result<(), String> {
    let s = |k: &str, d: &str| match cfg.get(k) {
        Some(Value::String(s)) => s.clone(),
        _ => d.to_string(),
    };
    let url = s("es_url", "").trim_end_matches('/').to_string();
    if entries.is_empty() || url.is_empty() {
        return Ok(());
    }
    let verify = cfg.get("es_verify_ssl").map_or(true, pyval::truthy);
    let index = format!("{}-{}", s("es_index_prefix", "seyalrun"), chrono::Local::now().format("%Y.%m.%d"));
    let mut lines: Vec<String> = vec![];
    for e in entries {
        lines.push(pyval::dumps_db(&json!({"index": {"_index": index}})));
        lines.push(pyval::dumps_db(e));
    }
    let body = lines.join("\n") + "\n";
    let c = client(verify, Duration::from_secs(10)).map_err(|e| e.to_string())?;
    let mut req = c.post(format!("{url}/_bulk")).header("Content-Type", "application/x-ndjson").body(body);
    let key = s("es_api_key", "");
    if !key.is_empty() {
        req = req.header("Authorization", format!("ApiKey {key}"));
    }
    let r = req.send().await.map_err(|e| http_error_text(&e))?;
    let code = r.status().as_u16();
    let text = r.text().await.unwrap_or_default();
    let head: String = text.chars().take(200).collect();
    if code >= 400 {
        return Err(format!("elasticsearch _bulk HTTP {code}: {head}"));
    }
    if let Ok(Value::Object(m)) = pyval::loads(text.as_bytes()) {
        if m.get("errors").is_some_and(pyval::truthy) {
            return Err(format!("elasticsearch _bulk partial failure: {head}"));
        }
    }
    Ok(())
}

/// `S3Backend.write_batch`.
pub async fn s3_write(http: &reqwest::Client, cfg: &Map<String, Value>, entries: &[Value]) -> Result<(), String> {
    let c = S3Cfg::from_value(cfg);
    if entries.is_empty() || c.bucket.is_empty() {
        return Ok(());
    }
    let now = chrono::Local::now();
    let key = format!("logs/{}/{}.ndjson.gz", now.format("%Y/%m/%d"), now.timestamp_millis());
    let text = entries.iter().map(pyval::dumps_db).collect::<Vec<_>>().join("\n") + "\n";
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(9));
    gz.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    let body = gz.finish().map_err(|e| e.to_string())?;
    c.put(http, &key, body).await
}
