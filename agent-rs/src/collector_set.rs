//! The agent's collectors, owned by the collection thread alone (port of
//! `agent/collector_set.hpp`, issue #87).

use thewatcher::collector_config::CollectorConfig;
use thewatcher::collectors::Collector;
use thewatcher::collectors::cpu::CpuCollector;
use thewatcher::collectors::disk::DiskCollector;
use thewatcher::collectors::log::{LogAllowlist, LogCollector};
use thewatcher::collectors::logins::LoginCollector;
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
    logins: LoginCollector,
    log: LogCollector,
}

impl CollectorSet {
    /// `log_allowlist` holds the SEC-10 allowlists; an empty list keeps its
    /// log source (files, journal units, Event Log channels) fail-closed.
    pub fn new(process_limit: i32, log_allowlist: LogAllowlist) -> Self {
        let mut log = LogCollector::new();
        log.set_allowlist(log_allowlist);
        Self {
            cpu: CpuCollector::new(),
            memory: MemoryCollector::new(),
            disk: DiskCollector::new(),
            process: ProcessCollector::new(process_limit),
            network: NetworkCollector::new(),
            logins: LoginCollector::new(),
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
        visit(&mut self.logins);
        visit(&mut self.log);
    }
}
