//! Executors (app/plugins/executors/*) and what they share: the request/result pair of
//! libs/pluginbase, the line publisher with its per-run secret masking (app/_masking.py),
//! and the registry that stands in for `discover_plugins`.

use crate::state::S;
use async_trait::async_trait;
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex},
};

pub mod account;
pub mod ansible;
pub mod bash;
pub mod chain;
pub mod hostops;
pub mod salt;
pub mod ssh;
pub mod ssh_keys;
pub mod ssh_known;
mod ssh_harness;
mod ssh_live;
mod agent;
pub use agent::harden_process;
mod pyyaml;
#[cfg(test)]
mod ansible_harness;

/// libs.pluginbase.RunRequest.
#[derive(Clone, Debug)]
pub struct RunRequest {
    pub action_type: String,
    pub target_host_ids: Vec<String>,
    pub credential_id: Option<String>,
    pub params: Map<String, Value>,
    /// user id, "user:<id>", "zabbix:<event_id>", or "schedule:<id>" (None = not set).
    pub triggered_by: Option<String>,
}

/// libs.pluginbase.RunResult.
#[derive(Clone, Debug, Default)]
pub struct RunResult {
    pub ok: bool,
    pub output: String,
    pub exit_code: Option<i64>,
    pub details: Map<String, Value>,
}

impl RunResult {
    pub fn new(ok: bool, output: impl Into<String>, exit_code: Option<i64>) -> Self {
        RunResult {
            ok,
            output: output.into(),
            exit_code,
            details: Map::new(),
        }
    }
}

/// An exception that escaped an executor. Its text is what Python's `str(exc)` gives, because
/// the runner publishes `[error] {exc}`.
#[derive(Debug, Clone)]
pub struct ExecError(pub String);
impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ExecError {}
impl From<String> for ExecError {
    fn from(s: String) -> Self {
        ExecError(s)
    }
}
impl From<&str> for ExecError {
    fn from(s: &str) -> Self {
        ExecError(s.to_string())
    }
}

/// Redaction of secret values from job output (app/_masking.py). One scope per run.
pub const REDACTED: &str = "***REDACTED***";
/// Below this length a "secret" is too generic to mask without destroying output.
pub const MIN_MASKABLE_LEN: usize = 6;

#[derive(Default)]
pub struct Masker {
    values: Mutex<HashSet<String>>,
}

impl Masker {
    pub fn new() -> Arc<Masker> {
        Arc::new(Masker::default())
    }
    /// `register`: a string of at least MIN_MASKABLE_LEN characters (Python len() counts code points).
    pub fn register(&self, v: &str) {
        if v.chars().count() >= MIN_MASKABLE_LEN {
            self.values
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(v.to_string());
        }
    }
    /// `register_secret_dict`: every string value of a credential's secret payload.
    pub fn register_secret_dict(&self, secret: &Value) {
        if let Value::Object(m) = secret {
            for v in m.values() {
                if let Value::String(s) = v {
                    self.register(s);
                }
            }
        }
    }
    /// `mask`: longest value first, plain substring replacement.
    pub fn mask(&self, text: &str) -> String {
        let g = self.values.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_empty() || text.is_empty() {
            return text.to_string();
        }
        let mut vals: Vec<&String> = g.iter().collect();
        // Python sorts by len() (code points), descending; ties keep set order (unspecified).
        vals.sort_by_key(|v| std::cmp::Reverse(v.chars().count()));
        let mut out = text.to_string();
        for v in vals {
            if out.contains(v.as_str()) {
                out = out.replace(v.as_str(), REDACTED);
            }
        }
        out
    }
}

enum Sink {
    /// The runner's: mask, publish to Redis `job:<run>:log`, append to the run's output_lines.
    Run {
        s: S,
        run_id: String,
        masker: Arc<Masker>,
        lines: tokio::sync::Mutex<Vec<String>>,
        max_lines: usize,
    },
    /// test_connection's `_collect`: lines are only kept (no masking scope outside a run).
    Collect(Mutex<Vec<String>>),
}

/// The `publish_line` callable of the Python executors.
#[derive(Clone)]
pub struct Publisher {
    sink: Arc<Sink>,
}

impl Publisher {
    /// For the runner: `initial` are the run's stored output lines.
    pub fn for_run(s: S, run_id: &str, masker: Arc<Masker>, initial: Vec<String>) -> Publisher {
        let max_lines = s.cfg.max_output_lines.max(0) as usize;
        Publisher {
            sink: Arc::new(Sink::Run {
                s,
                run_id: run_id.to_string(),
                masker,
                lines: tokio::sync::Mutex::new(initial),
                max_lines,
            }),
        }
    }
    /// A publisher that only collects (connection test).
    pub fn collecting() -> Publisher {
        Publisher {
            sink: Arc::new(Sink::Collect(Mutex::new(Vec::new()))),
        }
    }
    /// The collected lines (empty for a run publisher).
    pub fn collected(&self) -> Vec<String> {
        match &*self.sink {
            Sink::Collect(v) => v.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            _ => Vec::new(),
        }
    }
    /// `await publish_line(line)`.
    pub async fn line(&self, text: impl AsRef<str>) {
        match &*self.sink {
            Sink::Collect(v) => v
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(text.as_ref().to_string()),
            Sink::Run {
                s,
                run_id,
                masker,
                lines,
                max_lines,
            } => crate::runner::publish_run_line(s, run_id, masker, lines, *max_lines, text.as_ref()).await,
        }
    }
    /// `_masking.register(value)` for the run this publisher belongs to (no-op outside a run).
    pub fn register(&self, v: &str) {
        if let Sink::Run { masker, .. } = &*self.sink {
            masker.register(v);
        }
    }
    /// `_masking.register_secret_dict(secret)`.
    pub fn register_secret_dict(&self, secret: &Value) {
        if let Sink::Run { masker, .. } = &*self.sink {
            masker.register_secret_dict(secret);
        }
    }
    /// `_masking.mask(text)` in the run's scope (identity outside a run).
    pub fn mask(&self, text: &str) -> String {
        match &*self.sink {
            Sink::Run { masker, .. } => masker.mask(text),
            _ => text.to_string(),
        }
    }
}

/// One `ActionExecutor`. A dropped `execute` future is a Python task cancellation (the runner's
/// timeout): it must kill every child process group it started, and leave nothing running.
#[async_trait]
pub trait Executor: Send + Sync {
    /// `name`: the action_type.
    fn name(&self) -> &'static str;
    /// `notify_on_success` / `notify_on_failure` class attributes (default True).
    fn notify_on_success(&self) -> bool {
        true
    }
    fn notify_on_failure(&self) -> bool {
        true
    }
    /// `type(instance).__module__`, `__name__` and the first docstring line (inspect.getdoc,
    /// inherited), for GET /api/v1/internal/plugins.
    fn module(&self) -> &'static str;
    fn class(&self) -> &'static str;
    fn summary(&self) -> &'static str;
    async fn execute(
        &self,
        s: &S,
        req: &RunRequest,
        publish: &Publisher,
    ) -> Result<RunResult, ExecError>;
}

/// `ActionExecutor`'s own docstring, which every executor without one of its own inherits.
pub const BASE_SUMMARY: &str =
    "Runs one ``action_type`` (ansible_playbook, bash_script, account_push, rotate_secret, ...).";

#[derive(Default)]
pub struct Registry {
    map: BTreeMap<&'static str, Arc<dyn Executor>>,
}

impl Registry {
    pub fn new() -> Self {
        Registry::default()
    }
    pub fn add(&mut self, e: Arc<dyn Executor>) {
        self.map.insert(e.name(), e);
    }
    pub fn get(&self, name: &str) -> Option<Arc<dyn Executor>> {
        self.map.get(name).cloned()
    }
    pub fn names(&self) -> Vec<&'static str> {
        self.map.keys().copied().collect()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&&'static str, &Arc<dyn Executor>)> {
        self.map.iter()
    }
    /// Every executor of this service.
    pub fn builtin() -> Registry {
        let mut r = Registry::new();
        account::register(&mut r);
        ansible::register(&mut r);
        bash::register(&mut r);
        chain::register(&mut r);
        hostops::register(&mut r);
        salt::register(&mut r);
        r
    }
}
