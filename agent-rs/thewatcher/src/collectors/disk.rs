//! Mounted volume usage and read/write rates (port of `agent/collectors/disk_collector.*`).

use super::Collector;
use crate::metrics::SystemMetrics;

#[derive(Debug)]
pub struct DiskCollector {}

impl DiskCollector {
    pub fn new() -> Self {
        todo!("system collectors workstream")
    }
}

impl Collector for DiskCollector {
    fn name(&self) -> &'static str {
        "disk"
    }

    fn update(&mut self, _metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        todo!("system collectors workstream")
    }
}
