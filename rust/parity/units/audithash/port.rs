//! Thin wrapper over the real port in rust/crates/sr-audithash (shared with the Rust services).
#![forbid(unsafe_code)]

pub fn canonical(payload: serde_json::Value) -> Result<String, String> {
    Ok(sr_audithash::canonical(&payload))
}

pub fn compute_entry_hash(seq: i64, prev_hash: String, payload: serde_json::Value) -> Result<String, String> {
    Ok(sr_audithash::compute_entry_hash(seq, &prev_hash, &payload))
}

pub fn verify_chain(rows: Vec<serde_json::Value>) -> Result<serde_json::Value, String> {
    sr_audithash::verify_chain(&rows)
}
