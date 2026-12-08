//! The agent's collectors, owned by the collection thread alone (port of
//! `agent/collector_set.hpp`, issue #87).

use std::path::PathBuf;

use thewatcher::collector_config::CollectorConfig;
use thewatcher::collectors::Collector;
use thewatcher::collectors::cpu::CpuCollector;
use thewatcher::collectors::disk::DiskCollector;
use thewatcher::collectors::log::LogCollector;
use thewatcher::collectors::memory::MemoryCollector;
use thewatcher::collectors::network::NetworkCollector;
use thewatcher::collectors::process::ProcessCollector;

/// Every collector the agent runs. Typed members, so the process and log
/// collectors can be reached without downcasting.
#[derive(Debug)]
pub struct CollectorSet {
    cpu: CpuCollector,
    memory: MemoryCollector,
    disk: DiskCollector,
    process: ProcessCollector,
    network: NetworkCollector,
    log: LogCollector,
}

impl CollectorSet {
    /// `log_allowed_dirs` is the SEC-10 allowlist; an empty list keeps log
    /// monitoring fail-closed.
    pub fn new(process_limit: i32, log_allowed_dirs: Vec<PathBuf>) -> Self {
        let mut log = LogCollector::new();
        log.set_allowed_dirs(log_allowed_dirs);
        Self {
            cpu: CpuCollector::new(),
            memory: MemoryCollector::new(),
            disk: DiskCollector::new(),
            process: ProcessCollector::new(process_limit),
            network: NetworkCollector::new(),
            log,
        }
    }

    pub fn process_mut(&mut self) -> &mut ProcessCollector {
        &mut self.process
    }

    pub fn log_mut(&mut self) -> &mut LogCollector {
        &mut self.log
    }

    /// Applies the server-pushed process watches and log monitors.
    pub fn apply(&mut self, config: &CollectorConfig) {
        self.process.set_watches(config.processes.clone());
        self.log.set_configs(config.logs.clone());
    }

    /// Visits every collector in collection order.
    pub fn for_each(&mut self, mut visit: impl FnMut(&mut dyn Collector)) {
        visit(&mut self.cpu);
        visit(&mut self.memory);
        visit(&mut self.disk);
        visit(&mut self.process);
        visit(&mut self.network);
        visit(&mut self.log);
    }
}
