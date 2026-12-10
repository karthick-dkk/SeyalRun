//! Parse the output of automation-service's posture_facts job into host facts (app/facts.py).

use crate::pystr::{clip, is_digits, split_ws, splitlines};
use crate::pyval::{py_str, py_strip};
use regex::Regex;
use serde_json::{json, Value};
use std::{cmp::Ordering, collections::BTreeSet, io::Read, sync::OnceLock};

pub const BEGIN: &str = "SEYALRUN-FACTS-BEGIN";
pub const END: &str = "SEYALRUN-FACTS-END";
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
pub const UPDATES_UNKNOWN: &str = "pending updates unknown";

pub fn updates_known(warnings: &[Value]) -> bool {
    !warnings.iter().any(|w| py_str(w).contains(UPDATES_UNKNOWN))
}

fn rx(cell: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(p).expect("regex"))
}
fn host_prefix() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"^\[host:[^\]]*\] ?")
}
fn apt_list() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"^(?P<name>[^/\s]+)/(?P<suites>\S+)\s+(?P<ver>\S+)\s+(?P<arch>\S+)(?:\s+\[upgradable from: (?P<cur>[^\]]+)\])?")
}
fn apt_sim() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"^Inst (?P<name>\S+) (?:\[(?P<cur>[^\]]+)\] )?\((?P<ver>\S+) (?P<src>[^\[)]*)")
}
fn kernel_pkg() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"^linux-image-(\d[\w.+~-]*)$")
}
fn errata() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"^[A-Z]+-\d{4}[:\-]")
}
fn distro_hint() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"(?i)red hat|centos|rocky|alma|oracle")
}

const DEBIAN_IDS: [&str; 8] = ["debian", "ubuntu", "linuxmint", "raspbian", "kali", "pop", "elementary", "devuan"];
const RHEL_IDS: [&str; 13] = [
    "rhel", "centos", "rocky", "almalinux", "ol", "fedora", "amzn", "scientific", "eurolinux", "circle", "navix", "cloudlinux",
    "virtuozzo",
];
const SUSE_IDS: [&str; 8] = ["suse", "opensuse", "sles", "sled", "opensuse-leap", "opensuse-tumbleweed", "sle_hpc", "sles_sap"];

pub fn strip_prefix(line: &str) -> String {
    host_prefix().replace(line, "").into_owned()
}

/// The decoded record text between the last complete BEGIN/END pair.
pub fn extract_payload(output_lines: &[String]) -> Result<String, String> {
    let mut chunks: Option<Vec<String>> = None;
    let mut encoding = String::new();
    let mut complete: Option<(String, Vec<String>)> = None;
    for raw in output_lines {
        let line = strip_prefix(raw);
        let line = py_strip(&line);
        if line.starts_with(BEGIN) {
            let parts = split_ws(line);
            if parts.len() < 3 || parts[1] != "v1" {
                return Err(format!("unsupported facts payload header: {}", crate::pystr_repr(&clip(line, 80))));
            }
            encoding = parts[2].to_string();
            chunks = Some(vec![]);
            continue;
        }
        if line.starts_with(END) {
            if let Some(c) = chunks.take() {
                complete = Some((encoding.clone(), c));
            }
            continue;
        }
        if let Some(c) = chunks.as_mut() {
            if !line.is_empty() {
                c.push(line.to_string());
            }
        }
    }
    let Some((encoding, chunks)) = complete else {
        return Err("no complete facts payload in job output (collection failed or output truncated)".into());
    };
    use base64::{
        alphabet,
        engine::{general_purpose::GeneralPurposeConfig, DecodePaddingMode, GeneralPurpose},
        Engine,
    };
    let eng = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true).with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
    );
    let mut data = eng
        .decode(chunks.concat())
        .map_err(|_| "facts payload is not valid base64 (output was altered in transit)".to_string())?;
    if encoding == "gz" {
        let mut out = Vec::new();
        let mut d = flate2::read::GzDecoder::new(&data[..]).take(MAX_PAYLOAD_BYTES as u64 + 1);
        match d.read_to_end(&mut out) {
            Ok(_) => {}
            // a truncated stream yields what came out so far (the end sentinel check catches it)
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(_) => return Err("facts payload failed its gzip integrity check".into()),
        }
        if out.len() > MAX_PAYLOAD_BYTES {
            return Err("facts payload exceeds the size limit".into());
        }
        data = out;
    } else if encoding != "raw" {
        return Err(format!("unknown facts payload encoding {}", crate::pystr_repr(&encoding)));
    }
    let text = String::from_utf8_lossy(&data).into_owned();
    if !format!("\n{text}").contains("\nZ\tend") {
        return Err("facts payload is incomplete (no end sentinel)".into());
    }
    Ok(text)
}

fn os_release(lines: &[String]) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for line in lines {
        if !line.contains('=') || crate::pystr::lstrip(line).starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').unwrap();
        let mut v = py_strip(v).to_string();
        let cs: Vec<char> = v.chars().collect();
        if cs.len() >= 2 && cs[0] == cs[cs.len() - 1] && (cs[0] == '"' || cs[0] == '\'') {
            v = cs[1..cs.len() - 1].iter().collect();
        }
        out.insert(py_strip(k).to_string(), v);
    }
    out
}

pub fn distro_family(os_id: &str, id_like: &str, legacy: &str) -> &'static str {
    let mut ids: BTreeSet<String> = BTreeSet::from([os_id.to_lowercase()]);
    ids.extend(split_ws(&id_like.to_lowercase()).into_iter().map(String::from));
    let has = |l: &[&str]| l.iter().any(|x| ids.contains(*x));
    if has(&DEBIAN_IDS) {
        return "debian";
    }
    if has(&RHEL_IDS) || has(&["rhel", "fedora", "centos"]) {
        return "rhel";
    }
    if has(&SUSE_IDS) {
        return "suse";
    }
    if !legacy.is_empty() && distro_hint().is_match(legacy) {
        return "rhel";
    }
    ""
}

#[derive(PartialEq, Eq, Clone, Debug)]
enum Part {
    S(String),
    N(String), // digits, leading zeros stripped
}

fn natural_key(s: &str) -> Vec<Part> {
    // re.split(r"(\d+)", s): text, digits, text, ... (always an odd count)
    let mut out = vec![];
    let mut cur = String::new();
    let mut digits = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            if digits.is_empty() {
                out.push(Part::S(std::mem::take(&mut cur)));
            }
            digits.push(c);
        } else {
            if !digits.is_empty() {
                out.push(Part::N(digits.trim_start_matches('0').to_string()));
                digits.clear();
            }
            cur.push(c);
        }
    }
    if !digits.is_empty() {
        out.push(Part::N(digits.trim_start_matches('0').to_string()));
        out.push(Part::S(String::new()));
    } else {
        out.push(Part::S(cur));
    }
    out
}

fn cmp_key(a: &[Part], b: &[Part]) -> Ordering {
    for (x, y) in a.iter().zip(b.iter()) {
        let o = match (x, y) {
            (Part::S(p), Part::S(q)) => p.cmp(q),
            (Part::N(p), Part::N(q)) => p.len().cmp(&q.len()).then_with(|| p.cmp(q)),
            (Part::S(_), Part::N(_)) => Ordering::Less,
            (Part::N(_), Part::S(_)) => Ordering::Greater,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

fn split_nevra(nevra: &str) -> (String, String) {
    let (base, arch) = match nevra.rfind('.') {
        Some(i) => (&nevra[..i], &nevra[i + 1..]),
        None => return (nevra.to_string(), String::new()),
    };
    if base.is_empty() {
        return (nevra.to_string(), String::new());
    }
    let parts: Vec<&str> = base.rsplitn(3, '-').collect();
    let name = if parts.len() == 3 { parts[2].to_string() } else { base.to_string() };
    (name, arch.to_string())
}

fn parse_check_update(lines: &[String]) -> Vec<(String, String, String, String)> {
    let mut rows = vec![];
    let mut pending = String::new();
    for line in lines {
        if ["Obsoleting", "Security:", "Last metadata", "Loaded plugins"].iter().any(|p| line.starts_with(p)) {
            if line.starts_with("Obsoleting") {
                break;
            }
            continue;
        }
        let joined;
        let tokens: Vec<&str> = if !pending.is_empty() {
            joined = format!("{pending} {line}");
            split_ws(&joined)
        } else {
            split_ws(line)
        };
        let tokens: Vec<String> = tokens.into_iter().map(String::from).collect();
        pending = String::new();
        if tokens.len() == 1 {
            pending = tokens[0].clone();
            continue;
        }
        if tokens.len() < 2 || !tokens[0].contains('.') {
            continue;
        }
        let i = tokens[0].rfind('.').unwrap();
        rows.push((
            tokens[0][..i].to_string(),
            tokens[0][i + 1..].to_string(),
            tokens[1].clone(),
            tokens.get(2).cloned().unwrap_or_default(),
        ));
    }
    rows
}

pub fn parse_facts(text: &str) -> Value {
    use std::collections::HashMap;
    let mut rec: HashMap<String, Vec<Vec<String>>> = HashMap::new();
    for line in splitlines(text) {
        if line.is_empty() || !line.contains('\t') {
            continue;
        }
        let (kind, rest) = line.split_once('\t').unwrap();
        rec.entry(kind.to_string()).or_default().push(rest.split('\t').map(String::from).collect());
    }
    let none: Vec<Vec<String>> = vec![];
    let get = |k: &str| -> &Vec<Vec<String>> { rec.get(k).unwrap_or(&none) };
    let first = |k: &str| -> String {
        let v = get(k);
        if !v.is_empty() && !v[0].is_empty() {
            py_strip(&v[0][0]).to_string()
        } else {
            String::new()
        }
    };
    let join = |r: &Vec<String>| r.join("\t");
    let rel_lines: Vec<String> = get("R").iter().map(join).collect();
    let os_rel = os_release(&rel_lines);
    let legacy = first("L");
    let os_id = os_rel.get("ID").cloned().unwrap_or_default();
    let family = distro_family(&os_id, os_rel.get("ID_LIKE").map(String::as_str).unwrap_or(""), &legacy);
    let kernel = first("K");
    let pkg_manager = first("M");
    let warnings: Vec<String> = get("E").iter().map(join).collect();

    struct Inst {
        name: String,
        version: String,
        arch: String,
        source: String,
        source_version: String,
    }
    let mut installed: Vec<Inst> = vec![];
    for r in get("I") {
        if r.len() < 2 || r[0].is_empty() {
            continue;
        }
        let status = if r.len() > 3 { r[3].as_str() } else { "installed" };
        if !py_strip(status).ends_with("installed") || r[0] == "gpg-pubkey" {
            continue;
        }
        installed.push(Inst {
            name: r[0].clone(),
            version: r[1].clone(),
            arch: r.get(2).cloned().unwrap_or_default(),
            source: r.get(4).map(|s| py_strip(s).to_string()).unwrap_or_default(),
            source_version: r.get(5).map(|s| py_strip(s).to_string()).unwrap_or_default(),
        });
    }
    let mut by_name: HashMap<&str, &str> = HashMap::new();
    let mut by_name_arch: HashMap<(&str, &str), &str> = HashMap::new();
    for p in &installed {
        by_name.entry(&p.name).or_insert(&p.version);
        by_name_arch.insert((&p.name, &p.arch), &p.version);
    }

    struct Pend {
        name: String,
        arch: String,
        current: String,
        available: String,
        security: bool,
        source: String,
    }
    let mut pending: Vec<Pend> = vec![];
    for r in get("P") {
        let line = join(r);
        let Some(m) = apt_list().captures(&line) else { continue };
        let suites = m.name("suites").unwrap().as_str();
        let name = m.name("name").unwrap().as_str();
        let arch = m.name("arch").unwrap().as_str();
        let cur = match m.name("cur") {
            Some(c) => c.as_str().to_string(),
            None => by_name_arch.get(&(name, arch)).or_else(|| by_name.get(name)).map(|s| s.to_string()).unwrap_or_default(),
        };
        pending.push(Pend {
            name: name.into(),
            arch: arch.into(),
            current: cur,
            available: m.name("ver").unwrap().as_str().into(),
            security: suites.to_lowercase().contains("security"),
            source: suites.into(),
        });
    }
    for r in get("S") {
        let line = join(r);
        let Some(m) = apt_sim().captures(&line) else { continue };
        let src = py_strip(m.name("src").unwrap().as_str()).to_string();
        let name = m.name("name").unwrap().as_str();
        pending.push(Pend {
            name: name.into(),
            arch: String::new(),
            current: m.name("cur").map(|c| c.as_str().to_string()).unwrap_or_else(|| by_name.get(name).map(|s| s.to_string()).unwrap_or_default()),
            available: m.name("ver").unwrap().as_str().into(),
            security: src.to_lowercase().contains("security"),
            source: src,
        });
    }
    if !get("C").is_empty() {
        let mut security_names: BTreeSet<String> = BTreeSet::new();
        for r in get("Q") {
            let line = join(r);
            let toks = split_ws(&line);
            if toks.len() >= 3 && errata().is_match(toks[0]) {
                security_names.insert(split_nevra(toks[toks.len() - 1]).0);
            }
        }
        let cl: Vec<String> = get("C").iter().map(join).collect();
        for (name, arch, ver, repo) in parse_check_update(&cl) {
            let cur = by_name_arch.get(&(name.as_str(), arch.as_str())).or_else(|| by_name.get(name.as_str())).map(|s| s.to_string()).unwrap_or_default();
            pending.push(Pend { security: security_names.contains(&name), name, arch, current: cur, available: ver, source: repo });
        }
    }
    for r in get("W") {
        let line = join(r);
        let cols: Vec<&str> = line.split('|').map(py_strip).collect();
        if cols.len() >= 6 && !cols[2].is_empty() && !cols[4].is_empty() {
            pending.push(Pend {
                name: cols[2].into(),
                arch: cols[5].into(),
                current: cols[3].into(),
                available: cols[4].into(),
                security: false,
                source: cols[1].into(),
            });
        }
    }
    let mut reboot: Option<bool> = None;
    let mut method = String::new();
    for r in get("B") {
        if !r.is_empty() && (r[0] == "0" || r[0] == "1") {
            reboot = Some(r[0] == "1");
            method = r.get(1).cloned().unwrap_or_default();
        }
    }
    if reboot.is_none() && !kernel.is_empty() {
        let kernels = get("N");
        if !kernels.is_empty() {
            let key = |k: &Vec<String>| -> i128 {
                if k.len() > 2 && is_digits(&k[2]) {
                    k[2].parse().unwrap_or(0)
                } else {
                    0
                }
            };
            let mut newest = &kernels[0];
            for k in &kernels[1..] {
                if key(k) > key(newest) {
                    newest = k;
                }
            }
            if newest.len() > 1 {
                reboot = Some(newest[1] != kernel);
                method = "kernel-compare".into();
            }
        } else {
            let releases: Vec<String> =
                installed.iter().filter_map(|p| kernel_pkg().captures(&p.name).map(|m| m[1].to_string())).collect();
            if !releases.is_empty() {
                let mut newest = &releases[0];
                let mut nk = natural_key(newest);
                for r in &releases[1..] {
                    let k = natural_key(r);
                    if cmp_key(&k, &nk) == Ordering::Greater {
                        newest = r;
                        nk = k;
                    }
                }
                reboot = Some(!releases.contains(&kernel) || *newest != kernel);
                method = "kernel-compare".into();
            }
        }
    }
    let security_updates = pending.iter().filter(|p| p.security).count();
    let distro = os_rel.get("NAME").filter(|s| !s.is_empty()).cloned().or_else(|| Some(legacy.clone()).filter(|s| !s.is_empty())).unwrap_or(os_id.clone());
    let pretty = os_rel.get("PRETTY_NAME").filter(|s| !s.is_empty()).cloned().unwrap_or(legacy.clone());
    json!({
        "hostname": first("H"),
        "kernel": kernel,
        "arch": first("A"),
        "distro": distro,
        "distro_id": os_id,
        "distro_version": os_rel.get("VERSION_ID").cloned().unwrap_or_default(),
        "distro_pretty": pretty,
        "distro_family": family,
        "pkg_manager": pkg_manager,
        "installed": installed.iter().map(|p| json!({"name": p.name, "version": p.version, "arch": p.arch, "source": p.source, "source_version": p.source_version})).collect::<Vec<_>>(),
        "pending": pending.iter().map(|p| json!({"name": p.name, "arch": p.arch, "current": p.current, "available": p.available, "security": p.security, "source": p.source})).collect::<Vec<_>>(),
        "security_updates": security_updates,
        "reboot_required": reboot,
        "reboot_method": method,
        "warnings": warnings,
        "pending_known": updates_known(&warnings.iter().map(|w| Value::String(w.clone())).collect::<Vec<_>>()),
    })
}

/// Best human-readable reason from a failed run's output.
pub fn last_error_line(output_lines: &[String]) -> String {
    for raw in output_lines.iter().rev() {
        let s = strip_prefix(raw);
        let line = py_strip(&s);
        if line.is_empty() || line.starts_with(BEGIN) || line.starts_with(END) || (line.chars().count() > 300 && !line.contains(' ')) {
            continue;
        }
        if line.ends_with("fetching host info...") || line.ends_with("connecting...") || line.ends_with("connecting... (sudo)") {
            continue;
        }
        return clip(line, 500);
    }
    "facts job produced no output".into()
}
