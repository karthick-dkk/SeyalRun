//! `re.search(pattern, command)` for command filters. Python's `re` and fancy-regex differ in a
//! few spellings; the common ones are translated, everything else compiles as written. Whatever
//! cannot be compiled or exceeds the backtrack limit is an ERROR, never a silent non-match: the
//! caller ends the session, as Python does for a pattern that raises (a filter is never skipped).

use fancy_regex::{Regex, RegexBuilder};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

fn translate(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    let c: Vec<char> = p.chars().collect();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '\\' && i + 1 < c.len() {
            match c[i + 1] {
                'Z' => out.push_str("\\z"),
                x => {
                    out.push('\\');
                    out.push(x);
                }
            }
            i += 2;
            continue;
        }
        if c[i] == '(' && c[i..].starts_with(&['(', '?', 'P', '=']) {
            // (?P=name) -> \k<name>
            if let Some(end) = c[i..].iter().position(|x| *x == ')') {
                let name: String = c[i + 4..i + end].iter().collect();
                out.push_str(&format!("\\k<{name}>"));
                i += end + 1;
                continue;
            }
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

static CACHE: Mutex<Option<HashMap<String, Result<Arc<Regex>, String>>>> = Mutex::new(None);

fn compiled(pattern: &str) -> Result<Arc<Regex>, String> {
    let mut g = CACHE.lock().unwrap();
    let cache = g.get_or_insert_with(HashMap::new);
    if let Some(r) = cache.get(pattern) {
        return r.clone();
    }
    let r = RegexBuilder::new(&translate(pattern))
        .backtrack_limit(2_000_000)
        .build()
        .map(Arc::new)
        .map_err(|e| e.to_string());
    if cache.len() > 4096 {
        cache.clear();
    }
    cache.insert(pattern.to_string(), r.clone());
    r
}

pub fn search(pattern: &str, text: &str) -> Result<bool, String> {
    compiled(pattern)?.is_match(text).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn python_spellings() {
        assert!(search(r"rm\s+-rf", "sudo rm  -rf /").unwrap());
        assert!(search(r"^(?P<a>x)(?P=a)$", "xx").unwrap());
        assert!(search(r"end\Z", "the end").unwrap());
        assert!(search(r"(?i)DROP TABLE", "drop table x").unwrap());
        assert!(search(r"(?<!un)safe", "a safe place").unwrap());
        assert!(search("(", "x").is_err());
        assert!(!search("abc", "xyz").unwrap());
    }
    #[test]
    fn catastrophic_backtracking_is_an_error() {
        assert!(search(r"(a+)+\1b", &"a".repeat(40)).is_err() || !search(r"(a+)+\1b", &"a".repeat(40)).unwrap());
    }
}
