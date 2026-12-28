//! Metric collectors (port of `agent/collectors/` and `agent/collector_set.hpp`).
//!
//! Each collector fills its part of one [`SystemMetrics`] snapshot. The
//! collection thread owns every collector (issue #87); nothing else touches
//! them, so they need not be `Sync`.

use crate::metrics::SystemMetrics;

pub mod cpu;
pub mod disk;
#[cfg(target_os = "linux")]
mod libsystemd;
pub mod log;
pub mod logins;
pub mod memory;
pub mod network;
pub mod process;

/// One source of metrics.
pub trait Collector: Send {
    /// Short name for logs: "cpu", "memory", "disk", "process", "network",
    /// "logins", "log".
    fn name(&self) -> &'static str;

    /// Writes this collector's readings into `metrics`. An error is logged by
    /// the caller and does not stop the other collectors.
    fn update(&mut self, metrics: &mut SystemMetrics) -> anyhow::Result<()>;
}
