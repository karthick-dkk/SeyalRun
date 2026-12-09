//! Wrapper over the real port in rust/crates/sr-keyshares. `split` stays in Python for the recording
//! (random polynomials); the Rust `split` is checked by round trip in the crate's tests.
#![forbid(unsafe_code)]

use serde_json::{json, Value};

fn bytes_of(v: &Value) -> Result<Vec<u8>, String> {
    let arr = match v {
        Value::Object(m) => m.get("$bytes").and_then(Value::as_array).ok_or("TypeError: not bytes")?,
        Value::Array(a) => a,
        _ => return Err("TypeError: not bytes".into()),
    };
    arr.iter().map(|b| b.as_u64().filter(|n| *n < 256).map(|n| n as u8).ok_or_else(|| "TypeError: not bytes".to_string())).collect()
}

pub fn combine(shares: Vec<Value>) -> Result<Vec<u8>, String> {
    // Python order: len(shares) < 2 first, then `for x, _ in shares` unpacks every element.
    if shares.len() < 2 {
        return Err("ValueError: need at least two shares".into());
    }
    let mut parsed = Vec::with_capacity(shares.len());
    let mut bad: Option<String> = None;
    for s in &shares {
        let pair: Vec<&Value> = match s {
            Value::Array(a) => a.iter().collect(),
            Value::Object(m) => m.values().collect(), // unpacks the keys; only the count matters
            Value::String(t) if t.chars().count() == 2 => {
                bad.get_or_insert("TypeError: share x is not an integer".into());
                continue;
            }
            Value::String(_) => return Err("ValueError: not enough values to unpack".into()),
            Value::Null => return Err("TypeError: cannot unpack non-iterable NoneType object".into()),
            Value::Bool(_) => return Err("TypeError: cannot unpack non-iterable bool object".into()),
            Value::Number(_) => return Err("TypeError: cannot unpack non-iterable int object".into()),
        };
        if pair.len() != 2 || matches!(s, Value::Object(_)) {
            return Err("ValueError: unpack error".into());
        }
        match (pair[0].as_i64(), bytes_of(pair[1])) {
            (Some(x), Ok(y)) => parsed.push((x, y)),
            _ => {
                bad.get_or_insert("TypeError: bad share".into());
            }
        }
    }
    if let Some(e) = bad {
        return Err(e);
    }
    sr_keyshares::combine(&parsed)
}

pub fn encode_share(x: i64, y: Vec<u8>, k: i64) -> Result<String, String> {
    Ok(sr_keyshares::encode_share(x, &y, k))
}

pub fn decode_share(text: String) -> Result<Value, String> {
    let (x, y, k) = sr_keyshares::decode_share(&text)?;
    Ok(json!({"$tuple": [x, {"$bytes": y}, k]}))
}
