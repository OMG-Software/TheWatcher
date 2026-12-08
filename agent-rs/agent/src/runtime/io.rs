//! The IO thread: the only user of the DEALER socket and of its monitor.
//!
//! It never blocks: sends are non-blocking, an unsent frame is kept and
//! retried, and the outbox lock is never held across a ZeroMQ call (issue
//! #83). It also runs the server's commands, because they change the settings
//! the other threads read and need the socket to flush a `DISCONNECT` ack.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use thewatcher::commands::{CommandMessage, CommandType, ConfigUpdate, SetIntervalArgs, SetProcessLimitArgs};
use thewatcher::limits::{COLLECTION_INTERVAL_RANGE, HEARTBEAT_INTERVAL_RANGE, PROCESS_LIMIT_RANGE, check_setting};
use thewatcher::proto::{FrameType, Wire, decode_frame, unpack};
use thewatcher::stop::StopToken;

use super::shared::{CollectorRequest, Shared};
use crate::zmq_settings::retry_on_eintr;

/// Poll slice: bounds how long a queued frame or a stop request waits.
const IO_SLICE_MS: i64 = 100;
/// How long a `DISCONNECT` acknowledgement may take to leave before exiting.
const DISCONNECT_FLUSH_GRACE: Duration = Duration::from_millis(500);
/// How often the flush at disconnect looks at the socket.
const FLUSH_POLL_MS: i64 = 20;
const INVALID_ARGUMENTS: &str = "invalid command arguments";

pub(super) struct Io {
    shared: Arc<Shared>,
    stop: StopToken,
    dealer: zmq::Socket,
    /// `None` when the monitor could not be set up; the agent then treats
    /// itself as connected from the start.
    monitor: Option<zmq::Socket>,
    /// The frame the socket refused; sent before anything else.
    unsent: Option<Vec<u8>>,
}

impl Io {
    pub(super) fn new(shared: Arc<Shared>, dealer: zmq::Socket, monitor: Option<zmq::Socket>) -> Self {
        let stop = shared.stop_token();
        Self {
            shared,
            stop,
            dealer,
            monitor,
            unsent: None,
        }
    }

    pub(super) fn run(mut self) {
        while !self.stop.stop_requested() {
            let blocked = !self.flush_outbox();
            let (dealer_readable, monitor_readable) = match self.poll(blocked) {
                Ok(readable) => readable,
                Err(error) => {
                    // A failing poll (ETERM, a closed socket) will not mend.
                    // Leaving the agent half alive would be worse than ending it.
                    log::error!("IO thread cannot poll its sockets: {error}");
                    self.shared.request_stop();
                    return;
                }
            };
            if monitor_readable {
                self.drain_monitor_events();
            }
            if dealer_readable {
                self.receive();
            }
        }
    }

    /// Waits up to one slice. Returns whether the dealer and the monitor are
    /// readable. While a frame is stuck the dealer is also watched for room.
    fn poll(&self, blocked: bool) -> zmq::Result<(bool, bool)> {
        let dealer_events = if blocked {
            zmq::POLLIN | zmq::POLLOUT
        } else {
            zmq::POLLIN
        };
        let mut items = vec![self.dealer.as_poll_item(dealer_events)];
        if let Some(monitor) = &self.monitor {
            items.push(monitor.as_poll_item(zmq::POLLIN));
        }
        retry_on_eintr(|| zmq::poll(&mut items, IO_SLICE_MS))?;
        Ok((
            items[0].is_readable(),
            items.get(1).is_some_and(|item| item.is_readable()),
        ))
    }

    // ── Connection state ────────────────────────────────────────────────────

    /// Reads the monitor's events and flips `connected` on a completed
    /// handshake or a lost connection (issue #89).
    fn drain_monitor_events(&self) {
        let Some(monitor) = &self.monitor else { return };
        loop {
            // A monitor message is [event id (u16) + value (u32), endpoint].
            let parts = match retry_on_eintr(|| monitor.recv_multipart(zmq::DONTWAIT)) {
                Ok(parts) => parts,
                Err(zmq::Error::EAGAIN) => return,
                Err(error) => {
                    log::warn!("Cannot read a socket monitor event: {error}");
                    return;
                }
            };
            let Some(&[low, high, ..]) = parts.first().map(Vec::as_slice) else {
                continue;
            };
            match u16::from_le_bytes([low, high]) {
                id if id == zmq::SocketEvent::HANDSHAKE_SUCCEEDED as u16 => {
                    log::info!("Data connection established");
                    self.shared.connected.store(true, Ordering::SeqCst);
                }
                id if id == zmq::SocketEvent::DISCONNECTED as u16 => {
                    log::warn!("Data connection lost");
                    self.shared.connected.store(false, Ordering::SeqCst);
                }
                _ => continue,
            }
            self.shared.collection.wake();
            self.shared.heartbeat.wake();
        }
    }

    // ── Sending ─────────────────────────────────────────────────────────────

    /// Sends one frame as `[empty delimiter, payload]`. Never blocks: returns
    /// false when the socket cannot take it now. Once the delimiter is
    /// accepted, ZeroMQ accepts the rest of the message without blocking.
    fn send_one(&self, payload: &[u8]) -> bool {
        // EINTR is repeated, not treated as a socket that rejects the frame (#185).
        match retry_on_eintr(|| self.dealer.send(&b""[..], zmq::SNDMORE | zmq::DONTWAIT)) {
            Ok(()) => {}
            Err(zmq::Error::EAGAIN) => return false,
            Err(error) => {
                // A frame the socket rejects outright is dropped, not retried forever.
                log::warn!("Dropping unsendable frame encoded_size={} error={error}", payload.len());
                return true;
            }
        }
        if let Err(error) = retry_on_eintr(|| self.dealer.send(payload, 0)) {
            log::warn!("Dropping unsendable frame encoded_size={} error={error}", payload.len());
        } else {
            log::trace!("Sent frame encoded_size={}", payload.len());
        }
        true
    }

    /// Sends queued frames until the outbox is empty (true) or the socket is
    /// full (false). The refused frame stays pending and is retried first.
    fn flush_outbox(&mut self) -> bool {
        loop {
            let frame = match self.unsent.take() {
                Some(frame) => frame,
                None => match self.shared.outbox.pop() {
                    Some(frame) => frame,
                    None => return true,
                },
            };
            if !self.send_one(&frame) {
                self.unsent = Some(frame);
                return false;
            }
        }
    }

    /// Waits up to `grace` for queued frames to leave the socket.
    fn flush_for(&mut self, grace: Duration) {
        let deadline = Instant::now() + grace;
        while !self.flush_outbox() && Instant::now() < deadline {
            let mut items = [self.dealer.as_poll_item(zmq::POLLOUT)];
            if let Err(error) = retry_on_eintr(|| zmq::poll(&mut items, FLUSH_POLL_MS)) {
                log::warn!("Cannot wait for the socket while flushing: {error}");
                return;
            }
        }
    }

    // ── Receiving ───────────────────────────────────────────────────────────

    fn receive(&mut self) {
        let parts = match retry_on_eintr(|| self.dealer.recv_multipart(zmq::DONTWAIT)) {
            Ok(parts) => parts,
            Err(zmq::Error::EAGAIN) => return,
            Err(error) => {
                log::warn!("Agent failed to receive a complete server frame: {error}");
                return;
            }
        };
        // The server's ROUTER sends [empty delimiter, payload].
        let [delimiter, payload] = parts.as_slice() else {
            log::warn!("Ignoring a server message with {} parts", parts.len());
            return;
        };
        if !delimiter.is_empty() {
            log::warn!("Ignoring a server message without the empty delimiter");
            return;
        }
        if let Err(error) = self.handle_frame(payload) {
            log::warn!("Frame decode error: {error}");
        }
    }

    fn handle_frame(&mut self, payload: &[u8]) -> Result<(), thewatcher::proto::ProtoError> {
        let frame = decode_frame(payload)?;
        match FrameType::from_u8(frame.frame_type) {
            Some(FrameType::Command) => {
                log::debug!("Received COMMAND frame payload_size={}", frame.payload.len());
                let command = unpack::<CommandMessage>(&frame.payload)?;
                self.handle_command(&command);
            }
            Some(FrameType::ConfigUpdate) => {
                log::debug!("Received CONFIG_UPDATE payload_size={}", frame.payload.len());
                let update = unpack::<ConfigUpdate>(&frame.payload)?;
                self.handle_config_update(update);
            }
            _ => {}
        }
        Ok(())
    }

    // ── Server-pushed configuration ─────────────────────────────────────────

    /// Applies a server-pushed config. An out-of-range value rejects the whole
    /// update and keeps the previous settings (issue #88).
    fn handle_config_update(&self, update: ConfigUpdate) {
        let checks = [
            (
                "collection interval",
                update.interval_seconds,
                COLLECTION_INTERVAL_RANGE,
            ),
            (
                "heartbeat interval",
                update.heartbeat_interval_seconds,
                HEARTBEAT_INTERVAL_RANGE,
            ),
            ("process limit", update.process_limit, PROCESS_LIMIT_RANGE),
        ];
        for (name, value, range) in checks {
            if let Some(reason) = check_setting(name, i64::from(value), range) {
                log::warn!("Rejected config update: {reason}");
                return;
            }
        }

        self.shared
            .interval_seconds
            .store(update.interval_seconds, Ordering::SeqCst);
        self.shared
            .heartbeat_interval_seconds
            .store(update.heartbeat_interval_seconds, Ordering::SeqCst);
        self.shared.process_limit.store(update.process_limit, Ordering::SeqCst);
        log::info!(
            "Applied config update interval_seconds={} heartbeat_interval_seconds={} process_limit={} \
             disk_configs={} network_configs={} process_watches={}",
            update.interval_seconds,
            update.heartbeat_interval_seconds,
            update.process_limit,
            update.collector_config.disks.len(),
            update.collector_config.networks.len(),
            update.collector_config.processes.len()
        );
        self.shared.collection.post(CollectorRequest::ApplyConfig {
            process_limit: update.process_limit,
            config: update.collector_config,
        });
        self.shared.heartbeat.wake();
    }

    // ── Commands ────────────────────────────────────────────────────────────

    /// Runs one server command and queues a `COMMAND_ACK`. Out-of-range values
    /// and unknown command types are acked with `success = false`; collector
    /// work is posted to the collection thread, which acks a restart and a
    /// status request itself once done.
    fn handle_command(&mut self, command: &CommandMessage) {
        log::debug!(
            "Handling command type={} command_id={} args_size={}",
            command.command_type,
            command.command_id,
            command.args.len()
        );
        let id = command.command_id.as_str();
        match CommandType::from_u8(command.command_type) {
            Some(CommandType::SetInterval) => {
                let Some(args) = self.parse_args::<SetIntervalArgs>(command) else {
                    return;
                };
                self.set_interval(id, args.interval_seconds);
            }
            Some(CommandType::SetProcessLimit) => {
                let Some(args) = self.parse_args::<SetProcessLimitArgs>(command) else {
                    return;
                };
                self.set_process_limit(id, args.limit);
            }
            Some(CommandType::RestartCollectors) => {
                self.shared.collection.post(CollectorRequest::Restart {
                    command_id: command.command_id.clone(),
                });
            }
            Some(CommandType::Pause) => {
                log::info!("Pausing metric collection");
                self.shared.paused.store(true, Ordering::SeqCst);
                self.shared.queue_ack(id, true, "paused");
            }
            Some(CommandType::Resume) => {
                log::info!("Resuming metric collection");
                self.shared.paused.store(false, Ordering::SeqCst);
                self.shared.collection.wake();
                self.shared.queue_ack(id, true, "resumed");
            }
            Some(CommandType::GetStatus) => {
                self.shared.collection.post(CollectorRequest::CollectNow {
                    command_id: command.command_id.clone(),
                });
            }
            Some(CommandType::Disconnect) => {
                log::info!("Disconnect command received");
                self.shared.queue_ack(id, true, "disconnecting");
                // Let the ack out before the process owner sees the stop and exits.
                self.flush_for(DISCONNECT_FLUSH_GRACE);
                self.shared.request_stop();
            }
            None => {
                log::warn!("Unknown command type={} command_id={id}", command.command_type);
                self.shared.queue_ack(id, false, "unknown command");
            }
        }
    }

    /// Decodes a command's arguments; a malformed payload is acked as failed.
    fn parse_args<T: Wire>(&self, command: &CommandMessage) -> Option<T> {
        match unpack::<T>(&command.args) {
            Ok(args) => Some(args),
            Err(error) => {
                log::warn!("Command {} rejected: {error}", command.command_id);
                self.shared.queue_ack(&command.command_id, false, INVALID_ARGUMENTS);
                None
            }
        }
    }

    fn set_interval(&self, command_id: &str, seconds: i32) {
        if let Some(reason) = check_setting("collection interval", i64::from(seconds), COLLECTION_INTERVAL_RANGE) {
            self.shared.queue_ack(command_id, false, &reason);
            return;
        }
        self.shared.interval_seconds.store(seconds, Ordering::SeqCst);
        self.shared.collection.wake();
        log::info!("Set collection interval to {seconds} seconds");
        self.shared
            .queue_ack(command_id, true, &format!("interval set to {seconds}"));
    }

    fn set_process_limit(&self, command_id: &str, limit: i32) {
        if let Some(reason) = check_setting("process limit", i64::from(limit), PROCESS_LIMIT_RANGE) {
            self.shared.queue_ack(command_id, false, &reason);
            return;
        }
        self.shared.process_limit.store(limit, Ordering::SeqCst);
        self.shared.collection.post(CollectorRequest::SetProcessLimit(limit));
        log::info!("Set process limit to {limit}");
        self.shared
            .queue_ack(command_id, true, &format!("process limit set to {limit}"));
    }
}
