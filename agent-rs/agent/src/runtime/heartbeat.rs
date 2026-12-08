//! The heartbeat thread: heartbeats and config requests on their own timers,
//! independent of the collection interval, of pause and of the metrics
//! backlog (issue #89).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use thewatcher::outbox::FramePriority;
use thewatcher::proto::FrameType;

use super::shared::Shared;

/// Idle wait while not connected.
const IDLE_SLICE: Duration = Duration::from_millis(250);

pub(super) fn run(shared: &Arc<Shared>) {
    let stop = shared.stop_token();
    let mut last_heartbeat: Option<Instant> = None;
    let mut last_config_request: Option<Instant> = None;
    let mut was_connected = false;

    while !stop.stop_requested() {
        let connected = shared.connected.load(Ordering::SeqCst);
        if connected != was_connected {
            // A fresh connection greets the server and asks for config at once.
            last_heartbeat = None;
            last_config_request = None;
            was_connected = connected;
        }

        let mut deadline = Instant::now() + IDLE_SLICE;
        if connected {
            let now = Instant::now();
            let heartbeat_every = Duration::from_secs(
                u64::try_from(shared.heartbeat_interval_seconds.load(Ordering::SeqCst).max(1)).unwrap_or(1),
            );
            let heartbeat_due = last_heartbeat.is_none_or(|last| now >= last + heartbeat_every);
            if heartbeat_due {
                shared.enqueue(FrameType::Heartbeat, Vec::new(), FramePriority::Urgent);
                last_heartbeat = Some(now);
            }
            let poll_every = shared.config_poll_interval;
            if last_config_request.is_none_or(|last| now >= last + poll_every) {
                shared.enqueue(FrameType::ConfigRequest, Vec::new(), FramePriority::Urgent);
                last_config_request = Some(now);
            }
            // Deadlines come from the current settings, so a lowered interval
            // takes effect on the next wake, not after the old one expires.
            deadline =
                (last_heartbeat.unwrap_or(now) + heartbeat_every).min(last_config_request.unwrap_or(now) + poll_every);
        }

        shared.heartbeat.wait_until(deadline, &stop);
    }
}
