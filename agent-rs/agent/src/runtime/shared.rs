//! State shared by the IO, collection and heartbeat threads.

use std::sync::atomic::{AtomicBool, AtomicI32};
use std::time::Duration;

use thewatcher::collector_config::CollectorConfig;
use thewatcher::commands::AckMessage;
use thewatcher::metrics::SystemMetrics;
use thewatcher::outbox::{FramePriority, Outbox};
use thewatcher::proto::{Frame, FrameType, encode_frame, pack};
use thewatcher::stop::{StopSource, StopToken};
use thewatcher::sysinfo;

use super::mailbox::Mailbox;
use crate::clock::unix_millis;

/// Work the IO thread posts for the collection thread, which owns the
/// collectors (issue #87).
#[derive(Debug)]
pub(super) enum CollectorRequest {
    ApplyConfig {
        process_limit: i32,
        config: CollectorConfig,
    },
    SetProcessLimit(i32),
    Restart {
        command_id: String,
    },
    CollectNow {
        command_id: String,
    },
}

/// What never changes while the agent runs.
#[derive(Debug)]
struct StaticInfo {
    os_name: String,
    os_version: String,
    hostname: String,
    platform: String,
}

#[derive(Debug)]
pub(super) struct Shared {
    pub(super) agent_id: String,
    /// How often to ask the server for its configuration.
    pub(super) config_poll_interval: Duration,
    /// One source, created with the agent and never reset, stops everything,
    /// so a stop requested at any moment is never lost.
    pub(super) stop: StopSource,
    pub(super) interval_seconds: AtomicI32,
    pub(super) heartbeat_interval_seconds: AtomicI32,
    pub(super) process_limit: AtomicI32,
    pub(super) paused: AtomicBool,
    pub(super) connected: AtomicBool,
    pub(super) outbox: Outbox,
    pub(super) collection: Mailbox<CollectorRequest>,
    /// Only woken, never given work.
    pub(super) heartbeat: Mailbox<()>,
    info: StaticInfo,
}

impl Shared {
    pub(super) fn new(
        agent_id: String,
        config_poll_interval: Duration,
        stop: StopSource,
        collection_interval: i32,
        heartbeat_interval: i32,
        process_limit: i32,
    ) -> Self {
        Self {
            agent_id,
            config_poll_interval,
            stop,
            interval_seconds: AtomicI32::new(collection_interval),
            heartbeat_interval_seconds: AtomicI32::new(heartbeat_interval),
            process_limit: AtomicI32::new(process_limit),
            paused: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            outbox: Outbox::default(),
            collection: Mailbox::new(),
            heartbeat: Mailbox::new(),
            info: StaticInfo {
                os_name: sysinfo::os_name(),
                os_version: sysinfo::os_version(),
                hostname: sysinfo::hostname(),
                platform: sysinfo::platform_string(),
            },
        }
    }

    pub(super) fn stop_token(&self) -> StopToken {
        self.stop.token()
    }

    /// Requests a stop and wakes every sleeping worker. Safe from any thread,
    /// including the IO thread; never joins.
    pub(super) fn request_stop(&self) {
        self.stop.request_stop();
        self.collection.wake();
        self.heartbeat.wake();
    }

    /// Encodes a frame from this agent and queues it.
    pub(super) fn enqueue(&self, frame_type: FrameType, payload: Vec<u8>, priority: FramePriority) {
        let encoded = encode_frame(&Frame {
            frame_type: frame_type as u8,
            agent_id: self.agent_id.clone(),
            timestamp_ms: unix_millis(),
            payload,
            ..Frame::default()
        });
        log::trace!("Outbox enqueue type={frame_type:?} encoded_size={}", encoded.len());
        self.outbox.push(encoded, priority);
    }

    pub(super) fn queue_ack(&self, command_id: &str, success: bool, message: &str) {
        let ack = AckMessage {
            command_id: command_id.to_string(),
            success,
            message: message.to_string(),
        };
        self.enqueue(FrameType::CommandAck, pack(&ack), FramePriority::Urgent);
        log::debug!(
            "Queued ACK command_id={command_id} ok={} message={message}",
            u8::from(success)
        );
    }

    /// The parts of a snapshot that are not collected.
    pub(super) fn fill_static_info(&self, metrics: &mut SystemMetrics) {
        metrics.os_name.clone_from(&self.info.os_name);
        metrics.os_version.clone_from(&self.info.os_version);
        metrics.hostname.clone_from(&self.info.hostname);
        metrics.platform.clone_from(&self.info.platform);
        metrics.uptime_seconds = sysinfo::uptime_seconds();
    }
}
