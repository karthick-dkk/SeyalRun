//! app/grouptree.py: host groups as a tree, pure functions over {group_id: parent_id}.

use std::collections::{HashMap, HashSet};

pub const MAX_DEPTH: usize = 8;
pub type Parents = HashMap<String, Option<String>>;

fn children_map(p: &Parents) -> HashMap<&str, Vec<&str>> {
    let mut out: HashMap<&str, Vec<&str>> = HashMap::new();
    for (g, parent) in p {
        if let Some(pp) = parent.as_deref().filter(|s| !s.is_empty()) {
            out.entry(pp).or_default().push(g);
        }
    }
    out
}

pub fn descendants(p: &Parents, roots: &[String]) -> HashSet<String> {
    let kids = children_map(p);
    let mut seen: HashSet<String> = HashSet::new();
    let mut stack: Vec<String> = roots.iter().filter(|r| !r.is_empty()).cloned().collect();
    while let Some(g) = stack.pop() {
        if !seen.insert(g.clone()) {
            continue;
        }
        if let Some(k) = kids.get(g.as_str()) {
            stack.extend(k.iter().map(|s| s.to_string()));
        }
    }
    seen
}

fn depth_of(p: &Parents, gid: &str) -> usize {
    let (mut depth, mut seen) = (0, HashSet::new());
    let mut cur = Some(gid.to_string());
    while let Some(c) = cur.filter(|c| !c.is_empty() && !seen.contains(c)) {
        seen.insert(c.clone());
        depth += 1;
        cur = p.get(&c).cloned().flatten();
    }
    depth
}

fn subtree_height(p: &Parents, gid: &str) -> usize {
    let kids = children_map(p);
    let (mut best, mut seen) = (0, HashSet::new());
    let mut stack = vec![(gid.to_string(), 1usize)];
    while let Some((cur, h)) = stack.pop() {
        if !seen.insert(cur.clone()) {
            continue;
        }
        best = best.max(h);
        if let Some(k) = kids.get(cur.as_str()) {
            stack.extend(k.iter().map(|s| (s.to_string(), h + 1)));
        }
    }
    best
}

/// Why `group_id` may not be placed under `new_parent` (None = it may).
pub fn parent_error(p: &Parents, group_id: Option<&str>, new_parent: Option<&str>) -> Option<String> {
    let np = new_parent.filter(|s| !s.is_empty())?;
    if !p.contains_key(np) {
        return Some("parent group not found".into());
    }
    let gid = group_id.filter(|s| !s.is_empty());
    if gid == Some(np) {
        return Some("a group cannot be its own parent".into());
    }
    if let Some(g) = gid {
        if descendants(p, &[g.to_string()]).contains(np) {
            return Some("that parent is inside this group's own subtree — it would create a cycle".into());
        }
    }
    let height = gid.map_or(1, |g| subtree_height(p, g));
    if depth_of(p, np) + height > MAX_DEPTH {
        return Some(format!("the host tree may be at most {MAX_DEPTH} levels deep"));
    }
    None
}
