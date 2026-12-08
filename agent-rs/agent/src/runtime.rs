//! The running agent: data-plane connection, IO, collection and heartbeat
//! threads (port of `agent/agent.*`).

use std::time::Duration;

use thewatcher::config::AgentConfig;
use thewatcher::stop::StopSource;

/// Tunables that tests shorten; production uses the defaults.
#[derive(Debug, Clone)]
pub struct AgentTimings {
    /// How often the agent asks the server for its configuration, independent
    /// of the collection interval and of pause (issue #89).
    pub config_poll_interval: Duration,
}

impl Default for AgentTimings {
    fn default() -> Self {
        Self {
            config_poll_interval: Duration::from_secs(10),
        }
    }
}

#[derive(Debug)]
pub struct Agent {}

impl Agent {
    /// Fails if an interval or the process limit is out of range.
    pub fn new(_config: AgentConfig, _timings: AgentTimings, _stop: StopSource) -> anyhow::Result<Self> {
        todo!("runtime workstream")
    }

    /// Enrolls, then connects and starts the threads. Returns without
    /// connecting if a stop was requested first.
    pub fn start(&mut self) -> anyhow::Result<()> {
        todo!("runtime workstream")
    }

    /// Requests a stop of enrollment and every thread; never joins.
    pub fn stop(&self) {
        todo!("runtime workstream")
    }

    pub fn stop_requested(&self) -> bool {
        todo!("runtime workstream")
    }

    /// True while the data-plane handshake with the server is complete.
    pub fn connected(&self) -> bool {
        todo!("runtime workstream")
    }
}
