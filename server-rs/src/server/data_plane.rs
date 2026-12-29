//! The ROUTER side of the server: one inbound frame at a time, the learned
//! agent routes (issue #141) and command dispatch (port of
//! `Server::handle_router_frame`, `dispatch_commands` and the route helpers
//! of `server/server.cpp`, with `server/ingest_sanitize.hpp` provided by the
//! lossy decoders of `thewatcher::proto::lossy`).

use std::time::{Duration, Instant};

use thewatcher::commands::{AckMessage, CommandType, ConfigUpdate};
use thewatcher::metrics::SystemMetrics;
use thewatcher::proto::{self, Frame, FrameType, LogMatch, lossy, pack};
use thewatcher::text_safety::sanitize_log_text;
use thewatcher_host::zmq_settings::retry_on_eintr;

use super::router_send::send_to_peer;
use super::{AgentRoute, DispatchedCommand, LoopState, Server, locked, now_ms};
use crate::agent_id::is_valid_agent_id;
use crate::alert_pipeline::log_match_request;
use crate::command_ack::apply_command_ack;
use crate::peer_address::parse_peer_ip;
use crate::store::{LogMatchRecord, MetricsRow};
use crate::zap::parse_session_identity;

fn frame_type_name(frame_type: u8) -> &'static str {
    match FrameType::from_u8(frame_type) {
        Some(FrameType::Heartbeat) => "HEARTBEAT",
        Some(FrameType::Metrics) => "METRICS",
        Some(FrameType::Command) => "COMMAND",
        Some(FrameType::CommandAck) => "COMMAND_ACK",
        Some(FrameType::ConfigUpdate) => "CONFIG_UPDATE",
        Some(FrameType::EnrollRequest) => "ENROLL_REQUEST",
        Some(FrameType::EnrollResponse) => "ENROLL_RESPONSE",
        Some(FrameType::ConfigRequest) => "CONFIG_REQUEST",
        Some(FrameType::LogMatch) => "LOG_MATCH",
        None => "UNKNOWN",
    }
}

/// The "Peer-Address" property libzmq attaches to a received message, or an
/// empty string when the transport sets none.
pub(super) fn peer_address_of(message: &mut zmq::Message) -> String {
    message.gets("Peer-Address").unwrap_or_default().to_string()
}

fn log_received_metrics_summary(agent_id: &str, metrics: &SystemMetrics, timestamp_ms: i64, payload_size: usize) {
    log::debug!(
        "Received metrics agent_id={agent_id} host={} platform={} timestamp_ms={timestamp_ms} payload_size={payload_size} \
         uptime_seconds={:.0} cpu_usage={:.2} memory_usage={:.2} disks={} networks={} processes={}",
        sanitize_log_text(&metrics.hostname),
        sanitize_log_text(&metrics.platform),
        metrics.uptime_seconds,
        metrics.cpu.usage_percent,
        metrics.memory.usage_percent,
        metrics.disks.len(),
        metrics.networks.len(),
        metrics.top_processes.len()
    );
    if let Some(disk) = metrics.disks.first() {
        log::trace!(
            "Received first disk agent_id={agent_id} mount={} fs={} usage={:.2} total_bytes={} used_bytes={}",
            sanitize_log_text(&disk.mount_point),
            sanitize_log_text(&disk.filesystem),
            disk.usage_percent,
            disk.total_bytes,
            disk.used_bytes
        );
    }
    if let Some(network) = metrics.networks.first() {
        log::trace!(
            "Received first network agent_id={agent_id} interface={} up={} recv_per_sec={} sent_per_sec={}",
            sanitize_log_text(&network.interface_name),
            u8::from(network.is_up),
            network.bytes_recv_per_sec,
            network.bytes_sent_per_sec
        );
    }
    if let Some(process) = metrics.top_processes.first() {
        log::trace!(
            "Received top process agent_id={agent_id} pid={} name={} cpu={:.2} rss_bytes={}",
            process.pid,
            sanitize_log_text(&process.name),
            process.cpu_percent,
            process.memory_rss_bytes
        );
    }
}

/// Receives the next part into `message`, repeating the call when a signal
/// interrupts it (issue #84).
fn receive_part(router: &zmq::Socket, message: &mut zmq::Message) -> zmq::Result<()> {
    retry_on_eintr(|| router.recv(message, 0))
}

impl Server {
    /// Drains one complete multipart message from the ROUTER and processes
    /// it. Undecodable frames are logged and dropped. SEC-04: with CURVE on,
    /// drops frames whose ZAP identity differs from `frame.agent_id`. SEC-09:
    /// drops frames from agents that are unknown, unapproved or rejected.
    /// SEC-07: stores data under the server receive time, not the agent
    /// timestamp. Handles METRICS, HEARTBEAT, CONFIG_REQUEST, COMMAND_ACK and
    /// LOG_MATCH frames; other types are ignored.
    pub(super) fn handle_router_frame(&self, state: &mut LoopState, router: &zmq::Socket) -> anyhow::Result<()> {
        // ROUTER prepends the sender's routing-id. Since issue #141 the agent no
        // longer sets it (libzmq generates one); 0.8.0 agents set it to their
        // agent_id. Either way it is only an address: identity comes from ZAP.
        // The agent DEALER explicitly sends [empty delimiter][payload], so the
        // server receives exactly: [identity][empty][payload].
        // Check RCVMORE before each further receive: a peer that sends fewer
        // parts would otherwise make the next blocking recv() wait for a later
        // message and stall this thread (enrollment, commands, offline scans).
        let mut identity_msg = zmq::Message::new();
        let mut delimiter_msg = zmq::Message::new();
        let mut payload_msg = zmq::Message::new();
        receive_part(router, &mut identity_msg)?;
        if !router.get_rcvmore()? {
            log::debug!("Dropping ROUTER message with no delimiter or payload frame");
            return Ok(());
        }
        receive_part(router, &mut delimiter_msg)?;
        if !router.get_rcvmore()? {
            log::debug!("Dropping ROUTER message with no payload frame");
            return Ok(());
        }
        receive_part(router, &mut payload_msg)?;

        // Drain unexpected extra frames so the socket state stays clean.
        while router.get_rcvmore()? {
            let mut extra = zmq::Message::new();
            receive_part(router, &mut extra)?;
        }

        if payload_msg.is_empty() {
            return Ok(());
        }

        let frame = match lossy::decode_frame(&payload_msg) {
            Ok(decoded) => decoded.value,
            Err(error) => {
                log::warn!("Frame decode error: {error}");
                return Ok(());
            }
        };

        let agent_id = frame.agent_id.as_str();
        let type_name = frame_type_name(frame.frame_type);
        // The id is a database key and a routing identity: with CURVE the ZAP
        // identity must equal it, without CURVE nothing else vouches for it, so
        // it must have the enrollment format before it reaches storage (#183).
        if !is_valid_agent_id(agent_id) {
            log::warn!(
                "Dropping frame with invalid agent_id format identity_size={} length={} type={type_name}",
                identity_msg.len(),
                agent_id.len()
            );
            return Ok(());
        }
        // Valid ids hold only letters, digits and "._-", so they are safe to log
        // as they are (#157); everything else peer-supplied goes through
        // sanitize_log_text.
        let log_id = agent_id;
        log::trace!(
            "Received frame identity_size={} agent_id={log_id} type={type_name} raw_type={} payload_size={} frame_timestamp={}",
            identity_msg.len(),
            frame.frame_type,
            frame.payload.len(),
            frame.timestamp_ms
        );

        // SEC-04: when CURVE is enabled, the ZAP-authenticated identity is
        // authoritative. frame.agent_id is attacker-controlled payload; a peer
        // whose key belongs to a different agent must not be able to poison
        // another agent's metrics, alerts or config.
        let mut session_key = String::new(); // the CURVE key this session authenticated with (#144)
        let mut session_generation: u64 = 0; // the approval generation of that key (#183)
        if !self.config.server_public_key.is_empty() {
            // libzmq stamps the ZAP user_id onto the peer's messages as the
            // "User-Id" metadata property; absent when the peer connected
            // without a ZAP identity.
            let authenticated_id = identity_msg.gets("User-Id").unwrap_or_default().to_string();
            let session = parse_session_identity(&authenticated_id);
            match session {
                Some(session) if session.agent_id == agent_id => {
                    session_key = session.key_z85;
                    session_generation = session.generation;
                }
                other => {
                    log::warn!(
                        "Dropping frame from authenticated agent_id={} claiming agent_id={log_id} type={type_name}",
                        other.map_or_else(|| "<none>".to_string(), |session| sanitize_log_text(&session.agent_id))
                    );
                    return Ok(());
                }
            }
        }

        // SEC-09: approval is enforced per frame, not only at handshake time.
        // ZAP removal only affects new handshakes, so a rejected or deleted
        // agent would otherwise keep feeding data on its live session.
        let record = match self.store.get_agent(agent_id)? {
            Some(record) if record.approved && !record.rejected => record,
            _ => {
                log::warn!("Dropping frame from non-approved agent_id={log_id} type={type_name}");
                self.forget_route(state, agent_id);
                return Ok(());
            }
        };

        // ADR-0018: a suspended tenant's agents are cut off, CURVE or not:
        // their frames are dropped and nothing is sent to them until it is
        // resumed. With CURVE, ZAP also holds their keys, which refuses new
        // handshakes; without it, this is the only check. A tenant that is
        // gone counts as suspended. The gate is held to the end of the frame,
        // so a suspension stored while it is handled waits for it.
        let _suspension_gate = self.api.api().suspension_gate();
        if self.store.tenant_suspended(record.tenant_id)?.unwrap_or(true) {
            log::debug!(
                "Dropping frame from agent_id={log_id} of suspended tenant_id={} type={type_name}",
                record.tenant_id
            );
            self.forget_route(state, agent_id);
            return Ok(());
        }

        // Issue #144: libzmq fixes the identity at the handshake, so a session
        // opened with a key that was since deleted or replaced still carries the
        // agent_id. Accept it only while its key is the record's current key. The
        // route is left alone: it belongs to the agent's current session.
        // Issue #183: a deleted agent approved again with the same key has the same
        // (agent_id, key), so the generation must match too: ZAP gives every fresh
        // approval a new one.
        if !self.config.server_public_key.is_empty()
            && (session_key != record.curve_public_key_z85
                || self.zap.generation_for_key(&session_key) != Some(session_generation))
        {
            log::warn!(
                "Dropping frame from a session whose key approval is no longer current agent_id={log_id} type={type_name}"
            );
            return Ok(());
        }

        // Issue #141: learn where this agent is reachable. With CURVE the frame
        // passed the ZAP identity check, so this connection belongs to agent_id.
        self.learn_route(
            state,
            agent_id,
            &identity_msg,
            record.tenant_id,
            record.heartbeat_interval,
        );

        // Update last_seen timestamp for every inbound frame.
        let was_offline = !record.connected;
        // Narrow update: only last_seen, connected and the peer address change, so a
        // concurrent operator save of any other column is never reverted (#51).
        // Issue #65: remember where the agent connects from. Only a valid IP is kept;
        // an unreadable address leaves the last known one in place.
        let peer_ip = parse_peer_ip(&peer_address_of(&mut identity_msg));
        self.store.touch_agent(agent_id, now_ms(), true, &peer_ip)?;
        if was_offline {
            state.offline_alerts.agent_seen(agent_id)?; // #156: an operator disconnect ends here
            self.store.archive_heartbeat_alerts_for_agent(agent_id, now_ms())?;
            log::info!("Agent reconnected, archived heartbeat alerts for agent_id={log_id}");
        }
        self.send_owed_resume(state, agent_id, was_offline)?;
        log::trace!("Updated last_seen for agent_id={log_id}");

        match FrameType::from_u8(frame.frame_type) {
            Some(FrameType::Metrics) => self.handle_metrics(state, agent_id, &frame),
            Some(FrameType::Heartbeat) => {
                // last_seen already updated; no further action needed.
                log::debug!(
                    "Heartbeat processed agent_id={log_id} timestamp_ms={} payload_size={}",
                    frame.timestamp_ms,
                    frame.payload.len()
                );
            }
            Some(FrameType::ConfigRequest) => self.handle_config_request(router, &identity_msg, agent_id)?,
            Some(FrameType::CommandAck) => self.handle_command_ack(state, agent_id, &frame),
            Some(FrameType::LogMatch) => self.handle_log_match(agent_id, &frame),
            _ => log::debug!(
                "Ignoring unsupported frame type={} from agent_id={log_id}",
                frame.frame_type
            ),
        }
        Ok(())
    }

    fn handle_metrics(&self, state: &mut LoopState, agent_id: &str, frame: &Frame) {
        let outcome = (|| -> anyhow::Result<()> {
            // #56: invalid UTF-8 in agent strings must not reach the status
            // engine, the store or any JSON: the lossy decoder has replaced
            // it. Re-encode the payload only when something changed, so
            // unchanged frames are still stored verbatim.
            let decoded = lossy::unpack::<SystemMetrics>(&frame.payload)?;
            let metrics = decoded.value;
            log_received_metrics_summary(agent_id, &metrics, frame.timestamp_ms, frame.payload.len());
            // SEC-07: the agent-supplied timestamp is untrusted. Storage,
            // status evaluation and, critically, the retention prune gate
            // all run on the server receive time; a future-dated frame can
            // no longer delete every agent's metric history.
            let server_now = now_ms();
            let row = MetricsRow {
                agent_id: agent_id.to_string(),
                timestamp_ms: server_now,
                // CBOR SystemMetrics, verbatim if clean
                metrics_cbor: if decoded.replaced {
                    pack(&metrics)
                } else {
                    frame.payload.clone()
                },
            };
            self.store.insert_metrics(&row)?;
            state.status_engine.evaluate_metrics(agent_id, &metrics, server_now)?;
            log::debug!(
                "Stored metrics agent_id={agent_id} timestamp_ms={server_now} payload_size={}",
                row.metrics_cbor.len()
            );
            Ok(())
        })();
        if let Err(error) = outcome {
            log::warn!("Metrics error for {agent_id}: {error}");
        }
    }

    fn handle_config_request(
        &self,
        router: &zmq::Socket,
        identity_msg: &zmq::Message,
        agent_id: &str,
    ) -> anyhow::Result<()> {
        let Some(agent) = self.store.get_agent(agent_id)? else {
            log::debug!("Ignoring config request from unknown agent_id={agent_id}");
            return Ok(());
        };
        let config = ConfigUpdate {
            interval_seconds: agent.valid_collection_interval(),
            process_limit: agent.process_limit,
            collector_config: agent.collector_config,
            heartbeat_interval_seconds: agent.heartbeat_interval,
        };
        log::debug!(
            "Sending config update agent_id={agent_id} interval_seconds={} heartbeat_interval_seconds={} \
             process_limit={} disk_configs={} network_configs={} process_watches={}",
            config.interval_seconds,
            config.heartbeat_interval_seconds,
            config.process_limit,
            config.collector_config.disks.len(),
            config.collector_config.networks.len(),
            config.collector_config.processes.len()
        );
        let response = Frame {
            frame_type: FrameType::ConfigUpdate as u8,
            agent_id: agent_id.to_string(),
            timestamp_ms: now_ms(),
            payload: pack(&config),
            ..Frame::default()
        };
        let encoded = proto::encode_frame(&response);
        // SEC-04: reply to the peer's real routing identity, not to the
        // agent_id claimed in the request payload. Without waiting, as for a
        // command: the frame's handler holds the suspension gate, so an agent
        // that does not read its replies must not stall the loop, and with it
        // a suspension and every API change. A reply that does not fit is
        // dropped; the agent asks again at its next config poll.
        if !send_to_peer(router, &identity_msg[..], &encoded)? {
            log::warn!("Config update not delivered (send queue full) agent_id={agent_id}");
        }
        Ok(())
    }

    fn handle_command_ack(&self, state: &mut LoopState, agent_id: &str, frame: &Frame) {
        let outcome = (|| -> anyhow::Result<AckMessage> {
            let ack = lossy::unpack::<AckMessage>(&frame.payload)?.value;
            if let Some(command) = state.dispatched_commands.get(&ack.command_id) {
                // SEC-04: the ACK must come from the agent the command was
                // dispatched to. A different agent guessing the command_id
                // must neither clear the pending command nor have its state
                // changed by it.
                if command.target_agent_id != agent_id {
                    log::warn!(
                        "Ignoring ACK from agent_id={agent_id} for command_id={} targeted at agent_id={}",
                        sanitize_log_text(&ack.command_id),
                        command.target_agent_id
                    );
                } else {
                    // Only DISCONNECT, PAUSE and RESUME change the stored agent;
                    // see apply_command_ack for why other ACKs leave it alone.
                    // The server's one StatusEngine is passed so its
                    // maintenance bookkeeping stays in step (#43, #44).
                    if ack.success
                        && let Some(command_type) = CommandType::from_u8(command.command_type)
                    {
                        apply_command_ack(
                            self.store.as_ref(),
                            &mut state.offline_alerts,
                            &mut state.status_engine,
                            agent_id,
                            command_type,
                            now_ms(),
                        )?;
                    }
                    if ack.success && command.command_type == CommandType::Resume as u8 {
                        self.api.api().settle_resume_ack(agent_id, &ack.command_id);
                    }
                    state.dispatched_commands.remove(&ack.command_id);
                }
            }
            Ok(ack)
        })();
        match outcome {
            Ok(ack) => log::info!(
                "ACK from {agent_id} cmd={} ok={} msg={}",
                sanitize_log_text(&ack.command_id),
                u8::from(ack.success),
                sanitize_log_text(&ack.message)
            ),
            Err(error) => log::warn!("Failed to unpack command ACK from {agent_id}: {error}"),
        }
    }

    fn handle_log_match(&self, agent_id: &str, frame: &Frame) {
        let outcome = (|| -> anyhow::Result<()> {
            // #56: the lossy decoder has already replaced invalid UTF-8.
            let log_match = lossy::unpack::<LogMatch>(&frame.payload)?.value;
            // SEC-07: record and alert times come from the server clock; the
            // agent-supplied frame timestamp is untrusted.
            let server_now = now_ms();
            self.store.insert_log_match(&LogMatchRecord {
                agent_id: agent_id.to_string(),
                indicator_name: log_match.indicator_name.clone(),
                path: log_match.path.clone(),
                matched_line: log_match.matched_line.clone(),
                severity: log_match.severity.clone(),
                created_at: server_now,
                ..LogMatchRecord::default()
            })?;
            log::info!(
                "Log match agent_id={agent_id} indicator={} severity={} path={}",
                sanitize_log_text(&log_match.indicator_name),
                sanitize_log_text(&log_match.severity),
                sanitize_log_text(&log_match.path)
            );

            // Raise an alert on the named indicator so it shows up on the
            // dashboard. The pipeline applies maintenance, silences, severity
            // validation, de-duplication and the webhook (#52). The text was
            // cleaned on ingest (#56) and is cut on a character boundary.
            self.alerts.raise(&log_match_request(
                agent_id,
                &log_match.indicator_name,
                &log_match.severity,
                &log_match.path,
                &log_match.matched_line,
                server_now,
            ))?;
            Ok(())
        })();
        if let Err(error) = outcome {
            log::warn!("LOG_MATCH error for {agent_id}: {error}");
        }
    }

    // ── Command dispatch ──────────────────────────────────────────────────────

    /// Whether a command queued for `agent_id` must not be sent because of
    /// its tenant: suspended now (a tenant that is gone counts as suspended),
    /// or suspended since the command was queued, though resumed already.
    /// False for an agent that is not stored.
    fn command_cut_off(&self, agent_id: &str, queued_after_suspensions: u64) -> anyhow::Result<bool> {
        Ok(match self.store.get_agent(agent_id)? {
            Some(agent) => {
                self.store.tenant_suspended(agent.tenant_id)?.unwrap_or(true)
                    || self
                        .api
                        .api()
                        .suspended_since(agent.tenant_id, queued_after_suspensions)
            }
            None => false,
        })
    }

    /// Takes pending commands from the API queue and sends each to its agent
    /// through the ROUTER. Each sent command is recorded with its target
    /// agent (SEC-04) to match its ACK. Commands go to the agent's learned
    /// route (issue #141); a command for an agent with no learned route, or
    /// whose send fails, is logged and dropped (#54).
    pub(super) fn dispatch_commands(&self, state: &mut LoopState, router: &zmq::Socket) {
        let commands = self.api.drain_commands();
        if !commands.is_empty() {
            log::debug!("Dispatching {} pending command(s)", commands.len());
        }

        for pending in commands {
            let agent_id = pending.agent_id;
            let command_id = pending.cmd.command_id.clone();
            let command_type = pending.cmd.command_type;
            let frame = Frame {
                frame_type: FrameType::Command as u8,
                agent_id: agent_id.clone(),
                timestamp_ms: now_ms(),
                payload: pack(&pending.cmd),
                ..Frame::default()
            };
            let encoded = proto::encode_frame(&frame);

            // ADR-0018: a command admitted before its agent's tenant was
            // suspended is not sent after it. The route goes too, as when a
            // frame of the agent is dropped. A failed read sends nothing. The
            // gate is held to the send, so a suspension stored meanwhile waits.
            let _suspension_gate = self.api.api().suspension_gate();
            match self.command_cut_off(&agent_id, pending.queued_after_suspensions) {
                Ok(false) => {}
                Ok(true) => {
                    log::warn!(
                        "Dropping command for agent_id={} of a suspended tenant command_id={command_id}",
                        sanitize_log_text(&agent_id)
                    );
                    self.forget_route(state, &agent_id);
                    continue;
                }
                Err(err) => {
                    log::error!(
                        "Dropping command for agent_id={} command_id={command_id}: cannot read its tenant: {err:#}",
                        sanitize_log_text(&agent_id)
                    );
                    continue;
                }
            }

            // Issue #141: send only to the route learned from this agent's own
            // authenticated frames. Until the agent has sent one, it is not
            // reachable and the command is dropped (as for any offline agent).
            let routing_id = match state.agent_routes.get(&agent_id) {
                Some(route) if !route.routing_id.is_empty() => route.routing_id.clone(),
                _ => {
                    log::warn!(
                        "Dropping command for agent_id={} with no known connection command_id={command_id}",
                        sanitize_log_text(&agent_id)
                    );
                    continue;
                }
            };

            // ROUTER send: [identity][empty delimiter][payload]
            // The agent DEALER receives [empty][payload] (identity is stripped).
            // ROUTER_MANDATORY makes this fail with EHOSTUNREACH when the peer is
            // gone; every part uses DONTWAIT so a full queue cannot block.
            match send_to_peer(router, &routing_id, &encoded) {
                Ok(true) => {
                    state.dispatched_commands.insert(
                        command_id.clone(),
                        DispatchedCommand {
                            command_type,
                            dispatched_at_ms: now_ms(),
                            target_agent_id: agent_id.clone(),
                        },
                    );
                    log::debug!(
                        "Dispatched command agent_id={} command_id={command_id} type={command_type}",
                        sanitize_log_text(&agent_id)
                    );
                }
                Ok(false) => log::warn!(
                    "Command not delivered (send queue full) agent_id={} command_id={command_id}",
                    sanitize_log_text(&agent_id)
                ),
                Err(error) => {
                    // #54: not delivered, so it is not recorded as dispatched and no
                    // ACK is awaited. The API refuses commands for agents it knows to
                    // be offline; this covers the window before the offline scan.
                    if error == zmq::Error::EHOSTUNREACH {
                        self.forget_route(state, &agent_id);
                    }
                    log::warn!(
                        "Command not delivered agent_id={} command_id={command_id}: {error}",
                        sanitize_log_text(&agent_id)
                    );
                }
            }
        }
    }

    // ── Learned routes ────────────────────────────────────────────────────────

    /// Issue #141: records that `agent_id` is reachable at `routing_id` (the
    /// connection of a frame that passed the identity checks). A routing id
    /// reaches at most one agent: another agent's route with the same id is
    /// removed. `tenant_id` is the agent's tenant, whose offline setting the
    /// route expires by, and `heartbeat_seconds` its heartbeat interval as
    /// stored now; route expiry uses both.
    /// Sends `agent_id` the RESUME it is owed (see `Api::owe_resume`), on a
    /// frame from it: at once when it comes back from offline, since what was
    /// sent before is lost, and otherwise only when no RESUME of its is
    /// waiting for an ACK. An agent back in maintenance is owed nothing.
    fn send_owed_resume(&self, state: &LoopState, agent_id: &str, was_offline: bool) -> anyhow::Result<()> {
        let api = self.api.api();
        // This frame's earlier reading of the agent's maintenance may be stale
        // (an operator's Resume may have ended it since): only the fresh
        // reading under the change lock, in try_queue_owed_resume, settles
        // the debt.
        if !api.resume_owed(agent_id) {
            return Ok(());
        }
        let in_flight = state
            .dispatched_commands
            .values()
            .any(|command| command.target_agent_id == agent_id && command.command_type == CommandType::Resume as u8);
        if (was_offline || !in_flight)
            && let Some(command_id) = api.try_queue_owed_resume(agent_id)?
        {
            log::info!(
                "Queued owed RESUME agent_id={} command_id={command_id}",
                sanitize_log_text(agent_id)
            );
        }
        Ok(())
    }

    fn learn_route(
        &self,
        state: &mut LoopState,
        agent_id: &str,
        routing_id: &[u8],
        tenant_id: i64,
        heartbeat_seconds: i32,
    ) {
        let now = Instant::now();
        if let Some(known) = state.agent_routes.get_mut(agent_id)
            && known.routing_id == routing_id
        {
            // Usual case: same connection as before.
            known.last_frame = now;
            known.tenant_id = tenant_id;
            known.heartbeat_seconds = heartbeat_seconds;
            return;
        }

        // The routing id moves to this agent: drop another agent's claim on it and
        // this agent's claim on its previous routing id.
        if let Some(owner) = state.route_owners.get(routing_id).cloned() {
            state.agent_routes.remove(&owner);
        }
        self.forget_route(state, agent_id);
        state.agent_routes.insert(
            agent_id.to_string(),
            AgentRoute {
                routing_id: routing_id.to_vec(),
                last_frame: now,
                tenant_id,
                heartbeat_seconds,
            },
        );
        state.route_owners.insert(routing_id.to_vec(), agent_id.to_string());
        self.publish_reachable_agents(state);
    }

    /// Removes `agent_id`'s route and its reverse-index entry, if present.
    pub(super) fn forget_route(&self, state: &mut LoopState, agent_id: &str) {
        let Some(route) = state.agent_routes.remove(agent_id) else {
            return;
        };
        state.route_owners.remove(&route.routing_id);
        self.publish_reachable_agents(state);
    }

    /// Copies the set of agents with a learned route where the API threads can
    /// read it. Called after every route change, which is rare (the per-frame
    /// fast path in `learn_route` changes nothing).
    fn publish_reachable_agents(&self, state: &LoopState) {
        let reachable = state.agent_routes.keys().cloned().collect();
        *locked(&self.reachable_agents) = reachable;
    }

    /// Drops routes whose agent has sent no frame for its route timeout (the
    /// per-agent offline timeout, or three heartbeats with offline detection
    /// off), so a closed connection's routing id cannot receive that agent's
    /// commands and the API refuses commands for it.
    ///
    /// It runs under the API's change lock, taken without waiting: while an
    /// API change holds it, expiry waits for the next tick. The interval and
    /// process-limit routes admit their command, store the setting and queue
    /// the command under that lock, so the commands queued by then are sent
    /// first, on the routes they were admitted against, and a route cannot
    /// expire between a command's admission and its sending.
    ///
    /// Two store reads per call, none per route: the tenants' offline settings
    /// and the approved agents' heartbeat intervals, so a heartbeat interval changed
    /// while the agent is silent counts at once. When either read fails, the
    /// routes still expire, with the setting last read and the intervals each
    /// route last had, and the error is returned afterwards.
    pub(super) fn expire_routes(&self, state: &mut LoopState, router: &zmq::Socket) -> anyhow::Result<()> {
        if state.agent_routes.is_empty() {
            return Ok(());
        }
        let Some(_change_guard) = self.api.api().try_change_lock() else {
            log::trace!("Route expiry waits for an API change to finish");
            return Ok(());
        };
        self.dispatch_commands(state, router);
        let read = self.read_route_timeouts(state);
        let timeouts = state.offline_alerts.last_route_timeouts();
        let now = Instant::now();
        let mut expired = Vec::new();
        for (agent_id, route) in &state.agent_routes {
            let seconds = timeouts.seconds_for(route.tenant_id, route.heartbeat_seconds);
            let timeout = Duration::from_secs(u64::try_from(seconds).unwrap_or(0));
            if now.saturating_duration_since(route.last_frame) > timeout {
                expired.push(agent_id.clone());
            }
        }
        for agent_id in &expired {
            log::debug!(
                "Forgetting route of agent_id={} with no frame within its route timeout",
                sanitize_log_text(agent_id)
            );
            if let Some(route) = state.agent_routes.remove(agent_id) {
                state.route_owners.remove(&route.routing_id);
            }
        }
        if !expired.is_empty() {
            self.publish_reachable_agents(state);
        }
        read
    }

    /// Reads the tenants' route timeout settings and refreshes each route's
    /// heartbeat interval from the agents' records.
    fn read_route_timeouts(&self, state: &mut LoopState) -> anyhow::Result<()> {
        state.offline_alerts.route_timeouts()?;
        for agent in self.store.list_approved_agents()? {
            if let Some(route) = state.agent_routes.get_mut(&agent.agent_id) {
                route.heartbeat_seconds = agent.heartbeat_interval;
            }
        }
        Ok(())
    }
}
