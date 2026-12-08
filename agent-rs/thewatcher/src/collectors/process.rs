//! Top-N processes by CPU, plus watched processes (port of
//! `agent/collectors/process_collector.*`).

use super::Collector;
use crate::collector_config::ProcessWatchConfig;
use crate::metrics::SystemMetrics;

#[derive(Debug)]
pub struct ProcessCollector {}

impl ProcessCollector {
    /// `limit` is the top-N count (1..=1000, `limits::PROCESS_LIMIT_RANGE`).
    pub fn new(_limit: i32) -> Self {
        todo!("process and log workstream")
    }

    pub fn set_limit(&mut self, _limit: i32) {
        todo!("process and log workstream")
    }

    /// Replaces the server-pushed watched processes.
    pub fn set_watches(&mut self, _watches: Vec<ProcessWatchConfig>) {
        todo!("process and log workstream")
    }
}

impl Collector for ProcessCollector {
    fn name(&self) -> &'static str {
        "process"
    }

    fn update(&mut self, _metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        todo!("process and log workstream")
    }
}
