//! Canonical JSON identical to Python's
//! `json.dumps(v, sort_keys=True, separators=(",", ":"))` (ensure_ascii=True).
//! The integrity digest stored by the Python service must still verify here,
//! so this is byte-for-byte, including non-ASCII escapes and float repr.

use serde_json::Value;
use std::fmt::Write;

pub fn canonical(v: &Value) -> String {
    let mut out = String::new();
    write_value(v, &mut out);
    out
}

fn write_value(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(u) = n.as_u64() {
                let _ = write!(out, "{u}");
            } else {
                // arbitrary_precision keeps the literal text. A literal with no
                // '.', 'e' or 'E' is an integer beyond i64/u64: Python prints it
                // exactly, so print the digits, not a lossy float.
                let lit = n.to_string();
                if lit.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
                    out.push_str(if lit == "-0" { "0" } else { &lit });
                } else {
                    out.push_str(&py_float(n.as_f64().unwrap_or(0.0)));
                }
            }
        }
        Value::String(s) => write_str(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            // Python sorts str keys by code point; Rust str Ord is by UTF-8
            // bytes, which orders identically to code points.
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write_value(&m[*k], out);
            }
            out.push('}');
        }
    }
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{:04x}", u);
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Python `float.__repr__`: shortest round-trip digits; positional notation
/// for 1e-4 <= |x| < 1e16, otherwise exponent with sign and >= 2 digits.
pub fn py_float(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    let sci = format!("{:e}", f.abs()); // shortest digits, e.g. "1.5e-7"
    let (mant, exp) = sci.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let sign = if f < 0.0 { "-" } else { "" };
    if (-4..16).contains(&exp) {
        let body = if exp >= 0 {
            let int_len = exp as usize + 1;
            if digits.len() <= int_len {
                format!("{}{}.0", digits, "0".repeat(int_len - digits.len()))
            } else {
                format!("{}.{}", &digits[..int_len], &digits[int_len..])
            }
        } else {
            format!("0.{}{}", "0".repeat((-exp - 1) as usize), digits)
        };
        format!("{sign}{body}")
    } else {
        let m = if digits.len() == 1 {
            digits.clone()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        format!(
            "{sign}{m}e{}{:02}",
            if exp < 0 { '-' } else { '+' },
            exp.abs()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorted_compact_ascii() {
        let v = json!({"b": 1, "a": [true, null, "é€😀\n\"x\""], "c": {"z": 1.5, "y": 2}});
        assert_eq!(
            canonical(&v),
            "{\"a\":[true,null,\"\\u00e9\\u20ac\\ud83d\\ude00\\n\\\"x\\\"\"],\"b\":1,\"c\":{\"y\":2,\"z\":1.5}}"
        );
    }
    #[test]
    fn del_and_big_ints_match_python() {
        // Python: json.dumps("\x7f") == '"\\u007f"'; ints are exact at any size.
        let v: Value = serde_json::from_str(r#"{"d":"\u007f","n":1180591620717411303424,"m":-9223372036854775809,"k":18446744073709551616,"f":1e2}"#).unwrap();
        assert_eq!(
            canonical(&v),
            "{\"d\":\"\\u007f\",\"f\":100.0,\"k\":18446744073709551616,\"m\":-9223372036854775809,\"n\":1180591620717411303424}"
        );
    }
    #[test]
    fn floats_match_python_repr() {
        for (f, s) in [
            (1.0, "1.0"),
            (0.5, "0.5"),
            (100.0, "100.0"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e-7, "1.5e-07"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.2345e22, "1.2345e+22"),
            (-2.5, "-2.5"),
            (123456.789, "123456.789"),
        ] {
            assert_eq!(py_float(f), s, "{f}");
        }
    }
}
