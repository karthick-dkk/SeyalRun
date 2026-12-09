//! S3 tiering backend (port of storage.py). Requests are signed with rusty-s3
//! and sent with reqwest, so there is no heavy SDK in the binary.

use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use serde_json::Value;
use std::{
    io::{Read, Write},
    time::Duration,
};

#[derive(Clone, Default, Debug)]
pub struct S3Target {
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub endpoint_url: String,
}

impl S3Target {
    pub fn configured(&self) -> bool {
        !self.bucket.is_empty()
            && !self.access_key_id.is_empty()
            && !self.secret_access_key.is_empty()
    }
    fn parts(&self) -> Result<(Bucket, Credentials), String> {
        let region = if self.region.is_empty() {
            "us-east-1"
        } else {
            &self.region
        };
        let (endpoint, style) = if self.endpoint_url.is_empty() {
            (
                format!("https://s3.{region}.amazonaws.com"),
                UrlStyle::VirtualHost,
            )
        } else {
            (self.endpoint_url.clone(), UrlStyle::Path) // MinIO and other compatible stores
        };
        let bucket = Bucket::new(
            endpoint
                .parse()
                .map_err(|e| format!("bad S3 endpoint: {e}"))?,
            style,
            self.bucket.clone(),
            region.to_string(),
        )
        .map_err(|e| e.to_string())?;
        Ok((
            bucket,
            Credentials::new(self.access_key_id.clone(), self.secret_access_key.clone()),
        ))
    }
}

pub fn key_for(rec_id: &str) -> String {
    format!("recordings/{rec_id}.json.gz")
}

pub async fn put(
    http: &reqwest::Client,
    t: &S3Target,
    key: &str,
    frames: &Value,
) -> Result<(), String> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(frames.to_string().as_bytes())
        .map_err(|e| e.to_string())?;
    let body = gz.finish().map_err(|e| e.to_string())?;
    let (bucket, creds) = t.parts()?;
    let url = bucket
        .put_object(Some(&creds), key)
        .sign(Duration::from_secs(300));
    let r = http
        .put(url)
        .header("content-type", "application/gzip")
        .body(body)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if r.status().is_success() {
        Ok(())
    } else {
        Err(format!("S3 PUT answered {}", r.status()))
    }
}

pub async fn get(http: &reqwest::Client, t: &S3Target, key: &str) -> Result<Value, String> {
    let (bucket, creds) = t.parts()?;
    let url = bucket
        .get_object(Some(&creds), key)
        .sign(Duration::from_secs(300));
    let r = http
        .get(url)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !r.status().is_success() {
        return Err(format!("S3 GET answered {}", r.status()));
    }
    let bytes = r.bytes().await.map_err(|e| e.without_url().to_string())?;
    let mut text = String::new();
    GzDecoder::new(&bytes[..])
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

pub async fn delete(http: &reqwest::Client, t: &S3Target, key: &str) -> Result<(), String> {
    let (bucket, creds) = t.parts()?;
    let url = bucket
        .delete_object(Some(&creds), key)
        .sign(Duration::from_secs(300));
    let r = http
        .delete(url)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    // S3 answers 204 for a missing key too, so a retry is harmless.
    if r.status().is_success() {
        Ok(())
    } else {
        Err(format!("S3 DELETE answered {}", r.status()))
    }
}
