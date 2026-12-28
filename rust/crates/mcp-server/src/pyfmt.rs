//! Python-identical text for JSON values: `str()`/`repr()` (used in f-strings of error
//! messages and URLs) and `json.dumps` in the two shapes the service uses.

use serde_json::{Number, Value};
use std::fmt::Write;

/// A JSON number as Python holds it after `json.loads`.
enum Num {
    /// Integer literal, exact digits (Python ints are unbounded).
    Int(String),
    Float(f64),
}

fn classify(n: &Number) -> Num {
    // arbitrary_precision keeps the literal text.
    let lit = n.to_string();
    if lit.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
        Num::Int(if lit == "-0" { "0".into() } else { lit })
    } else {
        Num::Float(num_f64(n))
    }
}

/// The float Python would hold for this literal (`1e999` is infinity, which serde's `as_f64`
/// does not report).
pub fn num_f64(n: &Number) -> f64 {
    n.as_f64()
        .or_else(|| n.to_string().parse::<f64>().ok())
        .unwrap_or(f64::NAN)
}

/// `str(float)` including the non-finite spellings.
fn float_str(f: f64) -> String {
    if f.is_nan() {
        "nan".into()
    } else if f.is_infinite() {
        if f > 0.0 { "inf" } else { "-inf" }.into()
    } else {
        sr_pyjson::py_float(f)
    }
}

/// Python `str(v)` of the value `json.loads` would have produced.
pub fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => py_repr(other),
    }
}

/// Python `repr(v)`.
pub fn py_repr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => match classify(n) {
            Num::Int(s) => s,
            Num::Float(f) => float_str(f),
        },
        Value::String(s) => repr_str(s),
        Value::Array(a) => {
            let items: Vec<String> = a.iter().map(py_repr).collect();
            format!("[{}]", items.join(", "))
        }
        Value::Object(m) => {
            let items: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("{}: {}", repr_str(k), py_repr(v)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

fn printable(c: char) -> bool {
    !(c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}'))
}

/// Python `repr(str)`.
fn repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if c.is_ascii() || printable(c) => out.push(c),
            c if (c as u32) <= 0xff => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if (c as u32) <= 0xffff => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08x}", c as u32);
            }
        }
    }
    out.push(quote);
    out
}

/// `json.dumps` of a value. `ensure_ascii` and `spaced` (`", "`/`": "` separators, the Python
/// default, versus compact) choose the shape. Non-finite floats are an error unless
/// `allow_nan` (Python: ValueError / `Infinity`).
pub fn dumps(v: &Value, ensure_ascii: bool, spaced: bool, allow_nan: bool) -> Result<String, ()> {
    let mut out = String::new();
    write_value(v, ensure_ascii, spaced, allow_nan, &mut out)?;
    Ok(out)
}

fn write_value(
    v: &Value,
    ascii: bool,
    spaced: bool,
    allow_nan: bool,
    out: &mut String,
) -> Result<(), ()> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => match classify(n) {
            Num::Int(s) => out.push_str(&s),
            Num::Float(f) if f.is_finite() => out.push_str(&sr_pyjson::py_float(f)),
            Num::Float(f) => {
                if !allow_nan {
                    return Err(());
                }
                out.push_str(if f.is_nan() {
                    "NaN"
                } else if f > 0.0 {
                    "Infinity"
                } else {
                    "-Infinity"
                });
            }
        },
        Value::String(s) => write_str(s, ascii, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(if spaced { ", " } else { "," });
                }
                write_value(x, ascii, spaced, allow_nan, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    out.push_str(if spaced { ", " } else { "," });
                }
                write_str(k, ascii, out);
                out.push_str(if spaced { ": " } else { ":" });
                write_value(x, ascii, spaced, allow_nan, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_str(s: &str, ascii: bool, out: &mut String) {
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
            c if (c as u32) < 0x20 || (ascii && (c as u32) > 0x7e) => {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn str_and_repr_follow_python() {
        assert_eq!(py_str(&json!(null)), "None");
        assert_eq!(py_str(&json!(true)), "True");
        assert_eq!(py_str(&parse("1.0")), "1.0");
        assert_eq!(py_str(&parse("1e2")), "100.0");
        assert_eq!(py_str(&parse("-0")), "0");
        assert_eq!(
            py_str(&parse("12345678901234567890123")),
            "12345678901234567890123"
        );
        assert_eq!(py_str(&parse("1e999")), "inf");
        assert_eq!(py_str(&json!("a'b")), "a'b");
        assert_eq!(
            py_str(&json!(["a", 1, null, {"k": [true]}])),
            "['a', 1, None, {'k': [True]}]"
        );
        assert_eq!(py_repr(&json!("it's")), "\"it's\"");
        assert_eq!(py_repr(&json!("it's \"x\"")), "'it\\'s \"x\"'");
        assert_eq!(py_repr(&json!("é\n\u{1}")), "'é\\n\\x01'");
    }

    #[test]
    fn dumps_shapes() {
        let v = parse(r#"{"a":[1,2.50,"é\u2014\n"],"b":{"c":null,"d":1E2}}"#);
        assert_eq!(
            dumps(&v, true, true, true).unwrap(),
            r#"{"a": [1, 2.5, "\u00e9\u2014\n"], "b": {"c": null, "d": 100.0}}"#
        );
        assert_eq!(
            dumps(&v, false, false, false).unwrap(),
            "{\"a\":[1,2.5,\"é—\\n\"],\"b\":{\"c\":null,\"d\":100.0}}"
        );
        // DEL is escaped with ensure_ascii only
        assert_eq!(
            dumps(&json!("\u{7f}"), true, false, false).unwrap(),
            "\"\\u007f\""
        );
        assert_eq!(
            dumps(&json!("\u{7f}"), false, false, false).unwrap(),
            "\"\u{7f}\""
        );
        // astral characters become surrogate pairs
        assert_eq!(
            dumps(&json!("😀"), true, false, false).unwrap(),
            "\"\\ud83d\\ude00\""
        );
    }

    #[test]
    fn non_finite_numbers() {
        let inf = parse("1e999");
        assert!(dumps(&inf, false, false, false).is_err());
        assert_eq!(dumps(&inf, true, true, true).unwrap(), "Infinity");
    }
}
