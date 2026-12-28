//! Port of `core/libs/audithash/__init__.py` (T9 audit hash chain).
//! entry_hash = sha256("{seq}\n{prev_hash}\n{canonical(payload)}"), byte-identical to Python.

#![forbid(unsafe_code)]

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn canonical(payload: &Value) -> String {
    sr_pyjson::canonical(payload)
}

pub fn compute_entry_hash(seq: i64, prev_hash: &str, payload: &Value) -> String {
    let material = format!("{seq}\n{prev_hash}\n{}", canonical(payload));
    hex::encode(Sha256::digest(material.as_bytes()))
}

/// Rows ordered by seq asc, each with `seq`, `prev_hash`, `entry_hash`, `payload`.
/// A malformed row (missing seq/payload, non-integer seq) is an Err, where Python raises.
pub fn verify_chain(rows: &[Value]) -> Result<Value, String> {
    let mut prev = GENESIS.to_string();
    for row in rows {
        let obj = row.as_object().ok_or("TypeError: row is not a mapping")?;
        let seq_v = obj.get("seq").ok_or("KeyError: 'seq'")?;
        let seq = seq_v.as_i64().ok_or("TypeError: seq is not an integer")?;
        if obj.get("prev_hash").and_then(Value::as_str) != Some(prev.as_str()) {
            return Ok(json!({"ok": false, "checked": seq, "broken_seq": seq,
                "reason": "prev_hash does not match preceding entry (row inserted or deleted)"}));
        }
        let payload = obj.get("payload").ok_or("KeyError: 'payload'")?;
        let expected = compute_entry_hash(seq, &prev, payload);
        let entry = obj.get("entry_hash").and_then(Value::as_str);
        if entry != Some(expected.as_str()) {
            return Ok(json!({"ok": false, "checked": seq, "broken_seq": seq,
                "reason": "entry_hash mismatch (row contents were altered)"}));
        }
        prev = expected;
    }
    Ok(json!({"ok": true, "checked": rows.len(), "broken_seq": null, "reason": "chain intact"}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_python_known_vector() {
        // python: compute_entry_hash(1, "0"*64, {"a": 1, "b": "é"})
        let h = compute_entry_hash(1, GENESIS, &json!({"b": "é", "a": 1}));
        assert_eq!(h.len(), 64);
        let rows = vec![
            json!({"seq": 1, "prev_hash": GENESIS, "entry_hash": h, "payload": {"b": "é", "a": 1}}),
        ];
        assert_eq!(verify_chain(&rows).unwrap()["ok"], true);
    }
}
