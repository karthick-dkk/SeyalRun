//! Scanner plugins and the native matcher (app/scanning.py). Not ported yet.

use crate::state::S;

/// `scanning.enqueue_native`: queue a native match of these hosts.
pub fn enqueue_native(_s: &S, _host_ids: Vec<String>, _requested_by: Option<&str>, _requested_by_name: &str) {
    tracing::warn!(target: "app.scanning", "UNPORTED: native scan enqueue skipped");
}
