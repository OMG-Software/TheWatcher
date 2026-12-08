//! Memory and swap usage (port of `agent/collectors/memory_collector.*`).

use super::Collector;
use crate::metrics::SystemMetrics;

#[derive(Debug)]
pub struct MemoryCollector {}

impl MemoryCollector {
    pub fn new() -> Self {
        todo!("system collectors workstream")
    }
}

impl Collector for MemoryCollector {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn update(&mut self, _metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        todo!("system collectors workstream")
    }
}
