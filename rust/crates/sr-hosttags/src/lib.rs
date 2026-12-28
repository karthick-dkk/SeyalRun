//! Port of `core/libs/hosttags/__init__.py`.
//!
//! Key `^[a-z0-9][a-z0-9_.-]{0,62}$`, value `^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$` (ASCII only, no
//! trailing newline allowed), selectors `k=v,k2=v2` (ANDed, canonical form sorted by key).
//! Error text mirrors Python (`TagError: ...`); `{x!r}` uses `py_repr`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};

pub const MAX_TAGS: usize = 50;
pub const MAX_SELECTOR_PAIRS: usize = 10;
pub const MAX_SELECTORS: usize = 50;

/// A tag or selector that does not meet the format. `Display` gives the Python message only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagError(pub String);

impl std::fmt::Display for TagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for TagError {}

fn err<T>(m: impl Into<String>) -> Result<T, TagError> {
    Err(TagError(m.into()))
}

/// Characters Python's `repr` escapes in a str although they are not ASCII control characters
/// (categories Zs other than space, Zl, Zp, Cf, Co and a few unassigned ranges). Approximate table.
fn py_unprintable(c: char) -> bool {
    let n = c as u32;
    c.is_control()
        || matches!(n, 0xA0 | 0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x1680 | 0x180E
            | 0x2000..=0x200F | 0x2028..=0x202F | 0x205F..=0x2064 | 0x2066..=0x206F | 0x3000
            | 0xD800..=0xDFFF | 0xE000..=0xF8FF | 0xFEFF | 0xFFF9..=0xFFFB | 0xF0000..=0x10FFFF)
}

/// Python `repr(str)`.
pub fn py_repr(s: &str) -> String {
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
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if py_unprintable(c) => {
                let n = c as u32;
                if n < 0x100 {
                    out.push_str(&format!("\\x{n:02x}"))
                } else if n < 0x10000 {
                    out.push_str(&format!("\\u{n:04x}"))
                } else {
                    out.push_str(&format!("\\U{n:08x}"))
                }
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python `str.isspace` characters: Unicode White_Space plus U+001C..U+001F.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `str.strip()`.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_space)
}

fn key_ok(k: &str) -> bool {
    let n = k.chars().count();
    if n == 0 || n > 63 {
        return false;
    }
    k.chars().enumerate().all(|(i, c)| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || (i > 0 && matches!(c, '_' | '.' | '-'))
    })
}

fn value_ok(v: &str) -> bool {
    let n = v.chars().count();
    if n == 0 || n > 128 {
        return false;
    }
    v.chars().enumerate().all(|(i, c)| {
        c.is_ascii_alphanumeric() || (i > 0 && matches!(c, '_' | '.' | ':' | '/' | '-'))
    })
}

pub fn check_pair(key: &str, value: &str) -> Result<(), TagError> {
    if !key_ok(key) {
        return err(format!(
            "invalid tag key {}: lower-case letters, digits, '_', '.', '-'; starts with a letter or digit; at most 63 characters",
            py_repr(key)
        ));
    }
    if !value_ok(value) {
        return err(format!(
            "invalid value for tag {}: letters, digits, '_', '.', ':', '/', '-'; starts with a letter or digit; at most 128 characters",
            py_repr(key)
        ));
    }
    Ok(())
}

/// A host's or group's own tags, checked, keys sorted. `tags` is in the caller's (dict) order, which
/// decides which invalid pair is reported first.
pub fn validate_tags(tags: &[(String, String)]) -> Result<BTreeMap<String, String>, TagError> {
    if tags.len() > MAX_TAGS {
        return err(format!("at most {MAX_TAGS} tags"));
    }
    let mut out = BTreeMap::new();
    for (k, v) in tags {
        check_pair(k, v)?;
        out.insert(k.clone(), v.clone());
    }
    Ok(out)
}

/// `"env=prod,app=payments"` -> `{"app": "payments", "env": "prod"}`.
pub fn parse_selector(text: &str) -> Result<BTreeMap<String, String>, TagError> {
    let parts: Vec<&str> = text.split(',').map(py_strip).collect();
    if py_strip(text).is_empty() || parts.iter().any(|p| p.is_empty()) {
        return err("a tag selector needs at least one key=value pair, separated by commas");
    }
    if parts.len() > MAX_SELECTOR_PAIRS {
        return err(format!(
            "a tag selector may AND at most {MAX_SELECTOR_PAIRS} pairs"
        ));
    }
    let mut out = BTreeMap::new();
    for part in parts {
        let Some((k, v)) = part.split_once('=') else {
            return err(format!("{} is not key=value", py_repr(part)));
        };
        let (k, v) = (py_strip(k), py_strip(v));
        check_pair(k, v)?;
        if out.contains_key(k) {
            return err(format!(
                "key {} appears twice in one selector \u{2014} a host has one value per key",
                py_repr(k)
            ));
        }
        out.insert(k.to_string(), v.to_string());
    }
    Ok(out)
}

pub fn format_selector(sel: &BTreeMap<String, String>) -> String {
    sel.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn canonical_selector(text: &str) -> Result<String, TagError> {
    Ok(format_selector(&parse_selector(text)?))
}

/// A rule's selector list: each canonical, duplicates dropped, order kept.
pub fn canonical_selectors<S: AsRef<str>>(items: &[S]) -> Result<Vec<String>, TagError> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let c = canonical_selector(item.as_ref())?;
        if !out.contains(&c) {
            out.push(c);
        }
    }
    if out.len() > MAX_SELECTORS {
        return err(format!("at most {MAX_SELECTORS} tag selectors on one rule"));
    }
    Ok(out)
}

/// Every pair of the selector is among the tags. An empty selector matches nothing.
pub fn matches(selector: &BTreeMap<String, String>, tags: &BTreeMap<String, String>) -> bool {
    !selector.is_empty() && selector.iter().all(|(k, v)| tags.get(k) == Some(v))
}

/// `{group: shortest distance}` in Python's dict insertion order; 1 for a group the host is directly in.
/// Cycle-safe: a group is expanded only when a strictly shorter distance to it is found.
pub fn group_distances(
    parent_of: &HashMap<String, Option<String>>,
    direct_groups: &[String],
) -> Vec<(String, usize)> {
    let mut order: Vec<String> = Vec::new();
    let mut dist: HashMap<String, usize> = HashMap::new();
    let mut frontier: Vec<(String, usize)> = direct_groups
        .iter()
        .filter(|g| !g.is_empty())
        .map(|g| (g.clone(), 1))
        .collect();
    while !frontier.is_empty() {
        let mut next = Vec::new();
        for (gid, d) in frontier {
            if dist.get(&gid).is_some_and(|&e| e <= d) {
                continue;
            }
            if !dist.contains_key(&gid) {
                order.push(gid.clone());
            }
            dist.insert(gid.clone(), d);
            if let Some(Some(p)) = parent_of.get(&gid) {
                if !p.is_empty() {
                    next.push((p.clone(), d + 1));
                }
            }
        }
        frontier = next;
    }
    order
        .into_iter()
        .map(|g| {
            let d = dist[&g];
            (g, d)
        })
        .collect()
}

/// `(tags, source)` for one host. `source[key]` is `None` for the host's own tag, else the id of the
/// group that supplied the winning value: own, then nearest group, ties by group name, then id.
pub type EffectiveTags = (BTreeMap<String, String>, BTreeMap<String, Option<String>>);

pub fn effective_tags(
    own: &BTreeMap<String, String>,
    direct_groups: &[String],
    parent_of: &HashMap<String, Option<String>>,
    group_tags: &HashMap<String, BTreeMap<String, String>>,
    group_names: &HashMap<String, String>,
) -> EffectiveTags {
    let mut tags = own.clone();
    let mut source: BTreeMap<String, Option<String>> =
        own.keys().map(|k| (k.clone(), None)).collect();
    let mut dist = group_distances(parent_of, direct_groups);
    dist.sort_by(|a, b| {
        let na = group_names.get(&a.0).map(String::as_str).unwrap_or("");
        let nb = group_names.get(&b.0).map(String::as_str).unwrap_or("");
        (a.1, na, &a.0).cmp(&(b.1, nb, &b.0))
    });
    for (gid, _) in &dist {
        if let Some(gt) = group_tags.get(gid) {
            for (k, v) in gt {
                if !tags.contains_key(k) {
                    tags.insert(k.clone(), v.clone());
                    source.insert(k.clone(), Some(gid.clone()));
                }
            }
        }
    }
    (tags, source)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: &str) -> String {
        x.to_string()
    }
    fn m(p: &[(&str, &str)]) -> BTreeMap<String, String> {
        p.iter().map(|(k, v)| (s(k), s(v))).collect()
    }

    #[test]
    fn pairs() {
        for (k, v) in [
            ("env", "prod"),
            ("k8s.io-zone_1", "eu-West-1"),
            ("9lives", "0"),
            ("owner", "team/dba"),
            ("port", "10.0.0.1:22"),
        ] {
            assert!(check_pair(k, v).is_ok(), "{k}={v}");
        }
        assert!(check_pair(&"x".repeat(63), &"y".repeat(128)).is_ok());
        for k in [
            "",
            "env\n",
            "Env",
            "-env",
            "_env",
            ".env",
            "e nv",
            "env=",
            "e,nv",
            &"x".repeat(64),
            "é",
        ] {
            assert!(check_pair(k, "prod").is_err(), "{k:?}");
        }
        for v in [
            "",
            "-prod",
            "/prod",
            "pr od",
            "a,b",
            "a=b",
            &"y".repeat(129),
            "prod\n",
            "ü",
            "a;b",
        ] {
            assert!(check_pair("env", v).is_err(), "{v:?}");
        }
    }

    #[test]
    fn messages_use_python_repr() {
        assert_eq!(
            check_pair("it's\n", "x").unwrap_err().0,
            "invalid tag key \"it's\\n\": lower-case letters, digits, '_', '.', '-'; starts with a letter or digit; at most 63 characters"
        );
        assert_eq!(py_repr("a'b\"c"), "'a\\'b\"c'");
    }

    #[test]
    fn tags_checked_and_capped() {
        let t = |p: &[(&str, &str)]| p.iter().map(|(k, v)| (s(k), s(v))).collect::<Vec<_>>();
        assert_eq!(
            validate_tags(&t(&[("env", "prod"), ("app", "x")])).unwrap(),
            m(&[("app", "x"), ("env", "prod")])
        );
        assert!(validate_tags(&t(&[("Bad", "x")])).is_err());
        let many: Vec<_> = (0..51).map(|i| (format!("k{i}"), s("v"))).collect();
        assert_eq!(validate_tags(&many).unwrap_err().0, "at most 50 tags");
    }

    #[test]
    fn selectors() {
        assert_eq!(
            canonical_selector("env=prod,app=payments").unwrap(),
            "app=payments,env=prod"
        );
        assert_eq!(
            canonical_selector(" env = prod , app=payments ").unwrap(),
            "app=payments,env=prod"
        );
        for bad in [
            "",
            " ",
            ",",
            "env",
            "env=",
            "=prod",
            "env=prod,",
            ",env=prod",
            "env=prod,,app=x",
            "Env=prod",
            "env=prod,env=dev",
            "env=prod;app=x",
        ] {
            assert!(parse_selector(bad).is_err(), "{bad:?}");
        }
        let eleven = (0..11)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse_selector(&eleven).unwrap_err().0,
            "a tag selector may AND at most 10 pairs"
        );
        assert_eq!(
            parse_selector("nope").unwrap_err().0,
            "'nope' is not key=value"
        );
        assert_eq!(
            canonical_selectors(&["env=prod,app=x", "app=x,env=prod", "team=dba"]).unwrap(),
            vec!["app=x,env=prod", "team=dba"]
        );
        assert!(canonical_selectors(&["env=prod", "nope"]).is_err());
    }

    #[test]
    fn matching() {
        let sel = parse_selector("env=prod,app=payments").unwrap();
        assert!(matches(
            &sel,
            &m(&[("env", "prod"), ("app", "payments"), ("team", "dba")])
        ));
        assert!(!matches(&sel, &m(&[("env", "prod")])));
        assert!(!matches(&sel, &m(&[("env", "Prod"), ("app", "payments")])));
        assert!(!matches(&BTreeMap::new(), &BTreeMap::new()));
    }

    #[allow(clippy::type_complexity)]
    fn fixture() -> (
        HashMap<String, Option<String>>,
        HashMap<String, BTreeMap<String, String>>,
        HashMap<String, String>,
    ) {
        let parents = [
            ("prod", None),
            ("web", Some("prod")),
            ("webeu", Some("web")),
            ("dev", None),
            ("zz", None),
            ("aa", None),
        ]
        .into_iter()
        .map(|(k, v)| (s(k), v.map(s)))
        .collect();
        let gtags = [
            ("prod", m(&[("env", "prod"), ("team", "ops")])),
            ("web", m(&[("app", "web"), ("team", "web")])),
            ("webeu", m(&[("region", "eu")])),
            ("dev", m(&[("env", "dev")])),
            ("zz", m(&[("tier", "gold")])),
            ("aa", m(&[("tier", "silver")])),
        ]
        .into_iter()
        .map(|(k, v)| (s(k), v))
        .collect();
        let names = [
            ("prod", "Prod"),
            ("web", "Web"),
            ("webeu", "WebEU"),
            ("dev", "Dev"),
            ("zz", "Alpha"),
            ("aa", "Zulu"),
        ]
        .into_iter()
        .map(|(k, v)| (s(k), s(v)))
        .collect();
        (parents, gtags, names)
    }

    #[test]
    fn inheritance() {
        let (p, g, n) = fixture();
        let eff = |own: &[(&str, &str)], groups: &[&str]| {
            let gs: Vec<String> = groups.iter().map(|x| s(x)).collect();
            effective_tags(&m(own), &gs, &p, &g, &n)
        };
        let (tags, src) = eff(&[], &["webeu"]);
        assert_eq!(
            tags,
            m(&[
                ("env", "prod"),
                ("team", "web"),
                ("app", "web"),
                ("region", "eu")
            ])
        );
        assert_eq!(src["region"], Some(s("webeu")));
        assert_eq!(eff(&[], &["prod"]).0["team"], "ops");
        let (t, sr) = eff(&[("env", "staging")], &["webeu"]);
        assert_eq!((t["env"].as_str(), sr["env"].clone()), ("staging", None));
        let (t, sr) = eff(&[], &["webeu", "prod"]);
        assert_eq!(
            (t["team"].as_str(), sr["team"].clone()),
            ("ops", Some(s("prod")))
        );
        for order in [["zz", "aa"], ["aa", "zz"]] {
            let (t, sr) = eff(&[], &order);
            assert_eq!(
                (t["tier"].as_str(), sr["tier"].clone()),
                ("gold", Some(s("zz")))
            );
        }
        assert_eq!(eff(&[], &["prod", "dev"]).0["env"], "dev");
        assert_eq!(
            eff(&[("env", "prod")], &[]),
            (
                m(&[("env", "prod")]),
                [(s("env"), None)].into_iter().collect()
            )
        );
    }

    #[test]
    fn cycle_terminates() {
        let parents: HashMap<_, _> = [(s("a"), Some(s("b"))), (s("b"), Some(s("a")))]
            .into_iter()
            .collect();
        let gtags: HashMap<_, _> = [
            (s("a"), m(&[("x", "1")])),
            (s("b"), m(&[("x", "2"), ("y", "3")])),
        ]
        .into_iter()
        .collect();
        let (t, _) = effective_tags(
            &BTreeMap::new(),
            &[s("a")],
            &parents,
            &gtags,
            &HashMap::new(),
        );
        assert_eq!(t, m(&[("x", "1"), ("y", "3")]));
        assert_eq!(
            group_distances(&parents, &[s("a")]),
            vec![(s("a"), 1), (s("b"), 2)]
        );
    }
}
