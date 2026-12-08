//! CPU usage, per-core usage, frequency, core counts and load averages (port
//! of `agent/collectors/cpu_collector.*`).

use super::Collector;
use crate::metrics::SystemMetrics;

#[derive(Debug)]
pub struct CpuCollector {}

impl CpuCollector {
    /// Takes the baseline tick sample so the first `update` reports a real value.
    pub fn new() -> Self {
        todo!("system collectors workstream")
    }
}

impl Collector for CpuCollector {
    fn name(&self) -> &'static str {
        "cpu"
    }

    fn update(&mut self, _metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        todo!("system collectors workstream")
    }
}
