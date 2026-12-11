//! Log de auditoria persistente em formato JSONL append-only.

use crate::receipt::current_unix_timestamp;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub timestamp_unix: u64,
    pub event: String,
    pub receipt_id: Option<String>,
    pub actor: Option<String>,
    pub detail: String,
}

pub struct AuditLogger {
    path: Option<PathBuf>,
    write_lock: Mutex<()>,
}

impl AuditLogger {
    pub fn to_file(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
            write_lock: Mutex::new(()),
        }
    }

    pub fn noop() -> Self {
        Self {
            path: None,
            write_lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn record(
        &self,
        event: &str,
        receipt_id: Option<&str>,
        actor: Option<&str>,
        detail: impl Into<String>,
    ) {
        let Some(path) = self.path.as_ref() else {
            return;
        };

        let entry = AuditEvent {
            timestamp_unix: current_unix_timestamp(),
            event: event.to_string(),
            receipt_id: receipt_id.map(ToString::to_string),
            actor: actor.map(ToString::to_string),
            detail: detail.into(),
        };

        let Ok(line) = serde_json::to_string(&entry) else {
            return;
        };

        let _guard = self.write_lock.lock().expect("audit lock poisoned");
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_logger_appends_valid_jsonl_lines() {
        let path = std::env::temp_dir().join(format!(
            "solana-intent-firewall-audit-test-{}.jsonl",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);

        let logger = AuditLogger::to_file(&path);
        logger.record("intent_simulated", Some("rcpt-1"), None, "0.005 SOL");
        logger.record("tx_executed", Some("rcpt-1"), Some("vinicius"), "sig-abc");

        let content = fs::read_to_string(&path).expect("audit file should exist");
        let lines: Vec<AuditEvent> = content
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid jsonl line"))
            .collect();

        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].event, "intent_simulated");
        assert_eq!(lines[1].event, "tx_executed");
        assert_eq!(lines[1].actor.as_deref(), Some("vinicius"));

        let _ = fs::remove_file(&path);
    }
}
