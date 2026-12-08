//! Per-interface traffic rates, errors, drops, addresses and state (port of `agent/collectors/network_collector.*`).

use super::Collector;
use crate::metrics::SystemMetrics;

#[derive(Debug)]
pub struct NetworkCollector {}

impl NetworkCollector {
    pub fn new() -> Self {
        todo!("system collectors workstream")
    }
}

impl Collector for NetworkCollector {
    fn name(&self) -> &'static str {
        "network"
    }

    fn update(&mut self, _metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        todo!("system collectors workstream")
    }
}
