//! The collection thread: the sole owner of the collectors (issue #87).
//!
//! It applies the requests the IO thread posts between collection passes,
//! collects on the configured interval while connected and not paused, and
//! queues each snapshot and log match as bulk frames.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use thewatcher::collector_config::CollectorConfig;
use thewatcher::collectors::log::LogAllowlist;
use thewatcher::metrics::SystemMetrics;
use thewatcher::outbox::FramePriority;
use thewatcher::proto::{FrameType, pack};

use super::shared::{CollectorRequest, Shared};
use crate::collector_set::CollectorSet;

/// Idle wait while not connected or paused.
const IDLE_SLICE: Duration = Duration::from_millis(250);

fn new_collectors(shared: &Shared) -> CollectorSet {
    CollectorSet::new(shared.process_limit.load(Ordering::SeqCst), LogAllowlist::from_env())
}

pub(super) fn run(shared: &Arc<Shared>) {
    let stop = shared.stop_token();
    let mut collectors = new_collectors(shared);
    // The last config the server pushed; a restart applies it again.
    let mut active_config = CollectorConfig::default();
    let mut last_collect: Option<Instant> = None;

    while !stop.stop_requested() {
        // Work posted by the IO thread: this thread is the only one that ever
        // touches the collectors.
        for request in shared.collection.take() {
            match request {
                CollectorRequest::ApplyConfig { process_limit, config } => {
                    active_config = *config;
                    collectors.process_mut().set_limit(process_limit);
                    collectors.apply(&active_config);
                }
                CollectorRequest::SetProcessLimit(limit) => collectors.process_mut().set_limit(limit),
                CollectorRequest::Restart { command_id } => {
                    log::info!("Restarting collectors");
                    collectors = new_collectors(shared);
                    collectors.apply(&active_config);
                    shared.queue_ack(&command_id, true, "collectors restarted");
                }
                CollectorRequest::CollectNow { command_id } => {
                    log::info!("Immediate status requested");
                    collect_and_send(shared, &mut collectors);
                    shared.queue_ack(&command_id, true, "status sent");
                }
            }
        }

        let now = Instant::now();
        let active = shared.connected.load(Ordering::SeqCst) && !shared.paused.load(Ordering::SeqCst);
        // Re-read every pass, so a changed interval applies at once.
        let interval =
            Duration::from_secs(u64::try_from(shared.interval_seconds.load(Ordering::SeqCst).max(1)).unwrap_or(1));
        if active && last_collect.is_none_or(|last| now >= last + interval) {
            collect_and_send(shared, &mut collectors);
            last_collect = Some(now);
        }

        let deadline = last_collect
            .filter(|_| active)
            .map_or(now + IDLE_SLICE, |last| last + interval);
        shared.collection.wait_until(deadline, &stop);
    }
}

/// Collects one snapshot, polls the log monitors, and queues any `LOG_MATCH`
/// frames and then the snapshot. A collector that fails is logged and skipped;
/// the others still report.
///
/// The snapshot goes last, as a [`FramePriority::Snapshot`]: a full bulk queue
/// drops queued snapshots before log matches, and drops a new snapshot rather
/// than a log match, so neither a burst of matches nor the snapshot after them
/// loses a match while a snapshot is there to give up.
fn collect_and_send(shared: &Shared, collectors: &mut CollectorSet) {
    log::trace!("Collecting system metrics snapshot");
    let mut metrics = SystemMetrics::default();
    shared.fill_static_info(&mut metrics);
    collectors.for_each(|collector| {
        log::trace!("Updating collector: {}", collector.name());
        if let Err(error) = collector.update(&mut metrics) {
            log::warn!("Collector {} failed: {error:#}", collector.name());
        }
    });
    log::debug!(
        "Collected metrics agent_id={} host={} platform={} uptime_seconds={:.0} cpu_usage={:.2} memory_usage={:.2} \
         disks={} networks={} processes={}",
        shared.agent_id,
        metrics.hostname,
        metrics.platform,
        metrics.uptime_seconds,
        metrics.cpu.usage_percent,
        metrics.memory.usage_percent,
        metrics.disks.len(),
        metrics.networks.len(),
        metrics.top_processes.len()
    );
    let dropped_before = shared.outbox.dropped();
    let log_collector = collectors.log_mut();
    log_collector.tick();
    for log_match in log_collector.take_matches() {
        log::debug!(
            "Queued LOG_MATCH frame indicator={} path={}",
            log_match.indicator_name,
            log_match.path
        );
        shared.enqueue(FrameType::LogMatch, pack(&log_match), FramePriority::Bulk);
    }
    shared.enqueue(FrameType::Metrics, pack(&metrics), FramePriority::Snapshot);

    let dropped = shared.outbox.dropped().saturating_sub(dropped_before);
    if dropped > 0 {
        log::warn!(
            "Outbox full: dropped {dropped} queued frame(s) while queueing this interval's metrics and log matches"
        );
    }
}
