//! `yaml.safe_dump(data, default_flow_style=False[, allow_unicode=True])` of PyYAML 6.0.x
//! (pure-Python SafeDumper), byte for byte, for JSON-shaped data: the inventory, vault vars,
//! salt roster and master config the subprocess executors write for their child processes.
//!
//! A port of the parts of yaml/emitter.py, serializer.py, representer.py and resolver.py that
//! this data reaches: sorted mapping keys, block collections, `[]`/`{}` for empty ones, the
//! YAML 1.1 implicit resolvers (a string that would re-read as a bool/int/float/null/timestamp
//! is quoted), plain / single-quoted / double-quoted scalars with PyYAML's 80-column folding,
//! and `? ` complex keys for keys that cannot be simple. Not modelled: anchors/aliases (PyYAML
//! only emits them when the same list/dict object appears twice; the executors never build
//! such data from strings), and lone surrogates (JSON text cannot carry them here).

use serde_json::{Map, Value};
use std::sync::OnceLock;

const BEST_INDENT: usize = 2;
const BEST_WIDTH: usize = 80;

fn is_break(c: char) -> bool {
    matches!(c, '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

fn is_ws_or_break(c: char) -> bool {
    matches!(
        c,
        '\0' | ' ' | '\t' | '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// The implicit resolvers of yaml/resolver.py (`$` also matches before a final newline).
fn resolvers() -> &'static [regex::Regex; 8] {
    static R: OnceLock<[regex::Regex; 8]> = OnceLock::new();
    R.get_or_init(|| {
        let mk = |p: &str| regex::Regex::new(&format!("^(?:{p})\\n?\\z")).expect("resolver regex");
        [
            mk("yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF"),
            mk(r"[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)"),
            mk(r"[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+"),
            mk("<<"),
            mk("~|null|Null|NULL|"),
            mk(r"[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]|[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?(?:[Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?"),
            mk("="),
            mk(r"!|&|\*"),
        ]
    })
}

/// Would this text, written plain, read back as a str (`resolve(ScalarNode, v, (True, False))`)?
fn resolves_to_str(v: &str) -> bool {
    !resolvers().iter().any(|r| r.is_match(v))
}

struct Analysis {
    empty: bool,
    multiline: bool,
    allow_flow_plain: bool,
    allow_block_plain: bool,
    allow_single_quoted: bool,
}

fn analyze(s: &[char], allow_unicode: bool) -> Analysis {
    if s.is_empty() {
        return Analysis {
            empty: true,
            multiline: false,
            allow_flow_plain: false,
            allow_block_plain: true,
            allow_single_quoted: true,
        };
    }
    let mut block_ind = false;
    let mut flow_ind = false;
    let mut line_breaks = false;
    let mut special = false;
    let (mut lead_sp, mut lead_br, mut trail_sp, mut trail_br) = (false, false, false, false);
    let (mut break_space, mut space_break) = (false, false);
    let starts = |p: &str| s.len() >= 3 && s[..3].iter().copied().eq(p.chars());
    if starts("---") || starts("...") {
        block_ind = true;
        flow_ind = true;
    }
    let mut preceded_ws = true;
    let mut followed_ws = s.len() == 1 || is_ws_or_break(s[1]);
    let (mut prev_space, mut prev_break) = (false, false);
    let n = s.len();
    for (index, &ch) in s.iter().enumerate() {
        if index == 0 {
            if "#,[]{}&*!|>'\"%@`".contains(ch) {
                flow_ind = true;
                block_ind = true;
            }
            if ch == '?' || ch == ':' {
                flow_ind = true;
                if followed_ws {
                    block_ind = true;
                }
            }
            if ch == '-' && followed_ws {
                flow_ind = true;
                block_ind = true;
            }
        } else {
            if ",?[]{}".contains(ch) {
                flow_ind = true;
            }
            if ch == ':' {
                flow_ind = true;
                if followed_ws {
                    block_ind = true;
                }
            }
            if ch == '#' && preceded_ws {
                flow_ind = true;
                block_ind = true;
            }
        }
        if is_break(ch) {
            line_breaks = true;
        }
        if !(ch == '\n' || ('\x20'..='\x7e').contains(&ch)) {
            let u = ch as u32;
            let uni = (ch == '\u{85}'
                || (0xA0..=0xD7FF).contains(&u)
                || (0xE000..=0xFFFD).contains(&u)
                || (0x10000..0x10FFFF).contains(&u))
                && ch != '\u{FEFF}';
            if !uni || !allow_unicode {
                special = true;
            }
        }
        if ch == ' ' {
            if index == 0 {
                lead_sp = true;
            }
            if index == n - 1 {
                trail_sp = true;
            }
            if prev_break {
                break_space = true;
            }
            prev_space = true;
            prev_break = false;
        } else if is_break(ch) {
            if index == 0 {
                lead_br = true;
            }
            if index == n - 1 {
                trail_br = true;
            }
            if prev_space {
                space_break = true;
            }
            prev_space = false;
            prev_break = true;
        } else {
            prev_space = false;
            prev_break = false;
        }
        preceded_ws = is_ws_or_break(ch);
        followed_ws = index + 2 >= n || is_ws_or_break(s[index + 2]);
    }
    let (mut flow_plain, mut block_plain, mut single) = (true, true, true);
    if lead_sp || lead_br || trail_sp || trail_br {
        flow_plain = false;
        block_plain = false;
    }
    if break_space {
        flow_plain = false;
        block_plain = false;
        single = false;
    }
    if space_break || special {
        flow_plain = false;
        block_plain = false;
        single = false;
    }
    if line_breaks {
        flow_plain = false;
        block_plain = false;
    }
    if flow_ind {
        flow_plain = false;
    }
    if block_ind {
        block_plain = false;
    }
    Analysis {
        empty: false,
        multiline: line_breaks,
        allow_flow_plain: flow_plain,
        allow_block_plain: block_plain,
        allow_single_quoted: single,
    }
}

/// `represent_float`: Python's repr, lower-cased, with `.0` before a bare exponent.
fn float_text(n: &serde_json::Number) -> String {
    let r = crate::pyval::num_text(n);
    match r.as_str() {
        "inf" => return ".inf".into(),
        "-inf" => return "-.inf".into(),
        "nan" => return ".nan".into(),
        _ => {}
    }
    let v = r.to_lowercase();
    if !v.contains('.') && v.contains('e') {
        v.replacen('e', ".0e", 1)
    } else {
        v
    }
}

/// (value text, implicit[0], is a str).
fn scalar_event(v: &Value) -> (String, bool, bool) {
    match v {
        Value::Null => ("null".into(), true, false),
        Value::Bool(b) => ((if *b { "true" } else { "false" }).into(), true, false),
        Value::Number(n) => {
            let lit = n.to_string();
            if lit.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
                (crate::pyval::num_text(n), true, false)
            } else {
                (float_text(n), true, false)
            }
        }
        Value::String(s) => (s.clone(), resolves_to_str(s), true),
        _ => unreachable!("collections are not scalars"),
    }
}

struct Em {
    out: String,
    allow_unicode: bool,
    indent: Option<usize>,
    indents: Vec<Option<usize>>,
    flow_level: usize,
    column: usize,
    whitespace: bool,
    indention: bool,
    open_ended: bool,
    root_ctx: bool,
    map_ctx: bool,
    simple_key_ctx: bool,
}

impl Em {
    fn increase_indent(&mut self, flow: bool, indentless: bool) {
        self.indents.push(self.indent);
        match self.indent {
            None => self.indent = Some(if flow { BEST_INDENT } else { 0 }),
            Some(i) if !indentless => self.indent = Some(i + BEST_INDENT),
            _ => {}
        }
    }
    fn pop_indent(&mut self) {
        self.indent = self.indents.pop().flatten();
    }
    fn write(&mut self, data: &str) {
        self.column += data.chars().count();
        self.out.push_str(data);
    }
    fn write_indicator(&mut self, ind: &str, need_ws: bool, whitespace: bool, indention: bool) {
        if !(self.whitespace || !need_ws) {
            self.write(" ");
        }
        self.write(ind);
        self.whitespace = whitespace;
        self.indention = self.indention && indention;
        self.open_ended = false;
    }
    fn write_indent(&mut self) {
        let indent = self.indent.unwrap_or(0);
        if !self.indention || self.column > indent || (self.column == indent && !self.whitespace) {
            self.write_line_break(None);
        }
        if self.column < indent {
            self.whitespace = true;
            let pad = " ".repeat(indent - self.column);
            self.out.push_str(&pad);
            self.column = indent;
        }
    }
    fn write_line_break(&mut self, br: Option<char>) {
        self.whitespace = true;
        self.indention = true;
        self.column = 0;
        self.out.push(br.unwrap_or('\n'));
    }
    fn breaks_out(&mut self, text: &[char], start: usize, end: usize) {
        for &br in &text[start..end] {
            if br == '\n' {
                self.write_line_break(None);
            } else {
                self.write_line_break(Some(br));
            }
        }
    }
    fn slice(text: &[char], start: usize, end: usize) -> String {
        if start >= end {
            String::new()
        } else {
            text[start..end].iter().collect()
        }
    }

    fn node(&mut self, v: &Value, root: bool, map: bool, simple_key: bool) {
        self.root_ctx = root;
        self.map_ctx = map;
        self.simple_key_ctx = simple_key;
        match v {
            Value::Array(a) => {
                if self.flow_level > 0 || a.is_empty() {
                    self.empty_flow("[", "]");
                } else {
                    self.block_sequence(a);
                }
            }
            Value::Object(m) => {
                if self.flow_level > 0 || m.is_empty() {
                    self.empty_flow("{", "}");
                } else {
                    self.block_mapping(m);
                }
            }
            _ => self.scalar(v),
        }
    }

    /// Flow collections only arise empty here (block style everywhere else).
    fn empty_flow(&mut self, open: &str, close: &str) {
        self.write_indicator(open, true, true, false);
        self.flow_level += 1;
        self.increase_indent(true, false);
        self.pop_indent();
        self.flow_level -= 1;
        self.write_indicator(close, false, false, false);
    }

    fn block_sequence(&mut self, a: &[Value]) {
        let indentless = self.map_ctx && !self.indention;
        self.increase_indent(false, indentless);
        for item in a {
            self.write_indent();
            self.write_indicator("-", true, false, true);
            self.node(item, false, false, false);
        }
        self.pop_indent();
    }

    fn check_simple_key(&self, key: &str) -> bool {
        let chars: Vec<char> = key.chars().collect();
        let a = analyze(&chars, self.allow_unicode);
        // len("!!str") + len(scalar)
        5 + chars.len() < 128 && !a.empty && !a.multiline
    }

    fn block_mapping(&mut self, m: &Map<String, Value>) {
        self.increase_indent(false, false);
        let mut items: Vec<(&String, &Value)> = m.iter().collect();
        items.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in items {
            let key = Value::String(k.clone());
            self.write_indent();
            if self.check_simple_key(k) {
                self.node(&key, false, true, true);
                self.write_indicator(":", false, false, false);
                self.node(v, false, true, false);
            } else {
                self.write_indicator("?", true, false, true);
                self.node(&key, false, true, false);
                self.write_indent();
                self.write_indicator(":", true, false, true);
                self.node(v, false, true, false);
            }
        }
        self.pop_indent();
    }

    fn scalar(&mut self, v: &Value) {
        self.increase_indent(true, false);
        let (text, implicit0, _is_str) = scalar_event(v);
        let chars: Vec<char> = text.chars().collect();
        let a = analyze(&chars, self.allow_unicode);
        // choose_scalar_style (no explicit style; implicit[1] holds for str, so no tag is
        // ever written for a quoted str; a non-str is always plain in block context).
        let plain = implicit0
            && !(self.simple_key_ctx && (a.empty || a.multiline))
            && ((self.flow_level > 0 && a.allow_flow_plain)
                || (self.flow_level == 0 && a.allow_block_plain));
        let split = !self.simple_key_ctx;
        if plain {
            self.write_plain(&chars, split);
        } else if a.allow_single_quoted && !(self.simple_key_ctx && a.multiline) {
            self.write_single_quoted(&chars, split);
        } else {
            self.write_double_quoted(&chars, split);
        }
        self.pop_indent();
    }

    fn write_plain(&mut self, text: &[char], split: bool) {
        if self.root_ctx {
            self.open_ended = true;
        }
        if text.is_empty() {
            return;
        }
        if !self.whitespace {
            self.write(" ");
        }
        self.whitespace = false;
        self.indention = false;
        let (mut spaces, mut breaks) = (false, false);
        let (mut start, mut end) = (0usize, 0usize);
        while end <= text.len() {
            let ch = text.get(end).copied();
            if spaces {
                if ch != Some(' ') {
                    if start + 1 == end && self.column > BEST_WIDTH && split {
                        self.write_indent();
                        self.whitespace = false;
                        self.indention = false;
                    } else {
                        let d = Self::slice(text, start, end);
                        self.write(&d);
                    }
                    start = end;
                }
            } else if breaks {
                // Unreachable for plain scalars (a line break forbids plain style).
                if !ch.is_some_and(is_break) {
                    if text[start] == '\n' {
                        self.write_line_break(None);
                    }
                    self.breaks_out(text, start, end);
                    self.write_indent();
                    self.whitespace = false;
                    self.indention = false;
                    start = end;
                }
            } else if ch.is_none_or(|c| c == ' ' || is_break(c)) {
                let d = Self::slice(text, start, end);
                self.write(&d);
                start = end;
            }
            if let Some(c) = ch {
                spaces = c == ' ';
                breaks = is_break(c);
            }
            end += 1;
        }
    }

    fn write_single_quoted(&mut self, text: &[char], split: bool) {
        self.write_indicator("'", true, false, false);
        let (mut spaces, mut breaks) = (false, false);
        let (mut start, mut end) = (0usize, 0usize);
        while end <= text.len() {
            let ch = text.get(end).copied();
            if spaces {
                if ch != Some(' ') {
                    if start + 1 == end
                        && self.column > BEST_WIDTH
                        && split
                        && start != 0
                        && end != text.len()
                    {
                        self.write_indent();
                    } else {
                        let d = Self::slice(text, start, end);
                        self.write(&d);
                    }
                    start = end;
                }
            } else if breaks {
                if !ch.is_some_and(is_break) {
                    if text[start] == '\n' {
                        self.write_line_break(None);
                    }
                    self.breaks_out(text, start, end);
                    self.write_indent();
                    start = end;
                }
            } else if ch.is_none_or(|c| c == ' ' || is_break(c) || c == '\'') && start < end {
                let d = Self::slice(text, start, end);
                self.write(&d);
                start = end;
            }
            if ch == Some('\'') {
                self.write("''");
                start = end + 1;
            }
            if let Some(c) = ch {
                spaces = c == ' ';
                breaks = is_break(c);
            }
            end += 1;
        }
        self.write_indicator("'", false, false, false);
    }

    fn write_double_quoted(&mut self, text: &[char], split: bool) {
        self.write_indicator("\"", true, false, false);
        let (mut start, mut end) = (0usize, 0usize);
        let n = text.len();
        while end <= n {
            let ch = text.get(end).copied();
            let needs_escape = match ch {
                None => true,
                Some(c) => {
                    let u = c as u32;
                    "\"\\\u{85}\u{2028}\u{2029}\u{FEFF}".contains(c)
                        || !((0x20..=0x7E).contains(&u)
                            || (self.allow_unicode
                                && ((0xA0..=0xD7FF).contains(&u) || (0xE000..=0xFFFD).contains(&u))))
                }
            };
            if needs_escape {
                if start < end {
                    let d = Self::slice(text, start, end);
                    self.write(&d);
                    start = end;
                }
                if let Some(c) = ch {
                    let rep = match c {
                        '\0' => Some('0'),
                        '\x07' => Some('a'),
                        '\x08' => Some('b'),
                        '\x09' => Some('t'),
                        '\x0A' => Some('n'),
                        '\x0B' => Some('v'),
                        '\x0C' => Some('f'),
                        '\x0D' => Some('r'),
                        '\x1B' => Some('e'),
                        '"' => Some('"'),
                        '\\' => Some('\\'),
                        '\u{85}' => Some('N'),
                        '\u{A0}' => Some('_'),
                        '\u{2028}' => Some('L'),
                        '\u{2029}' => Some('P'),
                        _ => None,
                    };
                    let u = c as u32;
                    let d = match rep {
                        Some(r) => format!("\\{r}"),
                        None if u <= 0xFF => format!("\\x{u:02X}"),
                        None if u <= 0xFFFF => format!("\\u{u:04X}"),
                        None => format!("\\U{u:08X}"),
                    };
                    self.write(&d);
                    start = end + 1;
                }
            }
            if 0 < end
                && end + 1 < n
                && (ch == Some(' ') || start >= end)
                && self.column + end.saturating_sub(start) > BEST_WIDTH
                && split
            {
                let mut d = Self::slice(text, start, end);
                d.push('\\');
                if start < end {
                    start = end;
                }
                self.write(&d);
                self.write_indent();
                self.whitespace = false;
                self.indention = false;
                if text[start] == ' ' {
                    self.write("\\");
                }
            }
            end += 1;
        }
        self.write_indicator("\"", false, false, false);
    }
}

/// `yaml.safe_dump(v, default_flow_style=False, allow_unicode=allow_unicode)`.
pub fn safe_dump(v: &Value, allow_unicode: bool) -> String {
    let mut e = Em {
        out: String::new(),
        allow_unicode,
        indent: None,
        indents: Vec::new(),
        flow_level: 0,
        column: 0,
        whitespace: true,
        indention: true,
        open_ended: false,
        root_ctx: false,
        map_ctx: false,
        simple_key_ctx: false,
    };
    e.node(v, true, false, false);
    // DocumentEnd (implicit), then StreamEnd.
    e.write_indent();
    if e.open_ended {
        e.write_indicator("...", true, false, false);
        e.write_indent();
    }
    e.out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixtures recorded from PyYAML 6.0.3 in the Python image
    /// (rust/parity/automation_exec_b2_yaml_gen.py).
    #[test]
    fn matches_pyyaml_fixtures() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/automation_exec_b2_yaml.jsonl");
        let data = std::fs::read_to_string(path).expect("fixture file");
        let mut n = 0;
        for (i, line) in data.lines().enumerate() {
            let rec = crate::pyval::loads(line.as_bytes()).expect("fixture json");
            let input = &rec["input"];
            let uni = rec["allow_unicode"].as_bool().unwrap();
            let want = rec["output"].as_str().unwrap();
            let got = safe_dump(input, uni);
            assert_eq!(got, want, "fixture line {} (allow_unicode={uni})", i + 1);
            n += 1;
        }
        assert!(n >= 1000, "only {n} fixtures");
        eprintln!("pyyaml fixtures: {n} identical");
    }
}
