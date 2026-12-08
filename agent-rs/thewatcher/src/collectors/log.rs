//! Log file tailing with regex matches sent as `LOG_MATCH` frames (port of
//! `agent/collectors/log_collector.*`). SEC-10: only files under the
//! agent-local `LOG_ALLOWED_DIRS` allowlist are read; an empty allowlist
//! disables log monitoring (fail closed).

use std::path::PathBuf;

use super::Collector;
use crate::collector_config::LogMonitorConfig;
use crate::metrics::SystemMetrics;
use crate::proto::LogMatch;

/// Parses `LOG_ALLOWED_DIRS` (';' separated on Windows, ':' elsewhere) into
/// resolved directories. Unresolvable entries are dropped; unset gives an
/// empty list.
pub fn parse_log_allowed_dirs_from_env() -> Vec<PathBuf> {
    todo!("process and log workstream")
}

#[derive(Debug)]
pub struct LogCollector {}

impl LogCollector {
    pub fn new() -> Self {
        todo!("process and log workstream")
    }

    /// Replaces the monitored files; read state of dropped watches is discarded.
    pub fn set_configs(&mut self, _configs: Vec<LogMonitorConfig>) {
        todo!("process and log workstream")
    }

    /// SEC-10 allowlist. Entries are canonicalized; unresolvable ones are dropped.
    pub fn set_allowed_dirs(&mut self, _dirs: Vec<PathBuf>) {
        todo!("process and log workstream")
    }

    /// Reads new complete lines from every configured file and queues matches.
    pub fn tick(&mut self) {
        todo!("process and log workstream")
    }

    /// Returns and clears the matches queued since the last call.
    pub fn take_matches(&mut self) -> Vec<LogMatch> {
        todo!("process and log workstream")
    }
}

impl Collector for LogCollector {
    fn name(&self) -> &'static str {
        "log"
    }

    /// Does nothing: the agent calls `tick` and `take_matches` after each
    /// collection pass and sends the matches as their own frames.
    fn update(&mut self, _metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        Ok(())
    }
}
