//! JSON log lines in the shape of libs/securelog (Python):
//! {"ts", "level", "service", "logger", "message", "extra"?}
//! written to stdout and, like Python's FileHandler, appended to LOG_PATH
//! (default /var/log/seyalrun/zabbix-integration-service.jsonl) on the shared log volume
//! that zabbix-agent2 tails and the log shipper reads.

use serde_json::{json, Map, Value};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    sync::Mutex,
};
use tracing::{
    field::{Field, Visit},
    Event, Level, Subscriber,
};
use tracing_subscriber::{layer::Context, Layer};

pub struct JsonLines {
    service: &'static str,
    file: Option<Mutex<File>>,
}

impl JsonLines {
    /// The file is opened once; when it cannot be (no volume, wrong owner) the
    /// service still starts and says so on stdout. Python would refuse to start.
    pub fn new(service: &'static str, path: &str) -> Self {
        let file = if path.is_empty() {
            None
        } else {
            match OpenOptions::new().create(true).append(true).open(path) {
                Ok(f) => Some(Mutex::new(f)),
                Err(e) => {
                    println!(
                        "{}",
                        line(
                            service,
                            "warning",
                            "app.log",
                            &format!("cannot open log file {path}: {e}; logging to stdout only"),
                            Map::new()
                        )
                    );
                    None
                }
            }
        };
        Self { service, file }
    }
}

fn line(
    service: &str,
    level: &str,
    logger: &str,
    message: &str,
    extra: Map<String, Value>,
) -> String {
    let message = &redact_message(message);
    let mut v = json!({
        "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, false),
        "level": level, "service": service, "logger": logger, "message": message,
    });
    if !extra.is_empty() {
        let extra = extra
            .into_iter()
            .map(|(k, val)| {
                if redact_key(&k) {
                    (k, Value::String("***REDACTED***".into()))
                } else if val.as_str() == Some("\u{0}null") {
                    (k, Value::Null)
                } else {
                    (k, val)
                }
            })
            .collect();
        v["extra"] = Value::Object(extra);
    }
    v.to_string()
}

/// libs/securelog's message filter: `key[="']*[:=]["']*value` -> value redacted.
fn redact_message(msg: &str) -> String {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)((?:password|secret|token|vault|authorization|api[_-]?key|new_secret|private_key|passphrase)["']?\s*[:=]\s*["']?)([^"'\s,}]+)"#,
        )
        .unwrap()
    });
    re.replace_all(msg, "${1}***REDACTED***").into_owned()
}

/// libs/securelog's key filter: password|secret|token|vault|authorization|api[_-]?key|private_key|passphrase
fn redact_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    [
        "password",
        "secret",
        "token",
        "vault",
        "authorization",
        "api_key",
        "api-key",
        "apikey",
        "private_key",
        "passphrase",
    ]
    .iter()
    .any(|n| k.contains(n))
}

#[derive(Default)]
struct Fields {
    message: String,
    extra: Map<String, Value>,
}

impl Visit for Fields {
    fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
        let s = format!("{v:?}");
        if f.name() == "message" {
            self.message = s
        } else {
            self.extra.insert(f.name().into(), Value::String(s));
        }
    }
    fn record_str(&mut self, f: &Field, v: &str) {
        if f.name() == "message" {
            self.message = v.into()
        } else {
            self.extra.insert(f.name().into(), Value::String(v.into()));
        }
    }
    fn record_i64(&mut self, f: &Field, v: i64) {
        self.extra.insert(f.name().into(), json!(v));
    }
    fn record_u64(&mut self, f: &Field, v: u64) {
        self.extra.insert(f.name().into(), json!(v));
    }
    fn record_bool(&mut self, f: &Field, v: bool) {
        self.extra.insert(f.name().into(), json!(v));
    }
}

impl<S: Subscriber> Layer<S> for JsonLines {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut f = Fields::default();
        event.record(&mut f);
        let level = match *event.metadata().level() {
            Level::ERROR => "error",
            Level::WARN => "warning",
            Level::INFO => "info",
            Level::DEBUG => "debug",
            Level::TRACE => "debug",
        };
        let logger = event.metadata().target().replace("::", ".");
        let out = line(self.service, level, &logger, &f.message, f.extra);
        println!("{out}");
        if let Some(file) = &self.file {
            if let Ok(mut fh) = file.lock() {
                let _ = writeln!(fh, "{out}");
            }
        }
    }
}
