//! The enrollment REP socket (port of `Server::handle_enrollment` of
//! `server/server.cpp`).
//!
//! It is the one deliberately unauthenticated surface: any host that can
//! reach it can send requests. Every field is attacker-controlled, so the
//! request is validated, token-checked and rate-limited before it touches
//! storage.

use thewatcher::crypto::server_public_key_fingerprint;
use thewatcher::proto::{self, EnrollRequest, EnrollResponse, Frame, FrameType, lossy, pack};
use thewatcher::text_safety::sanitize_log_text;

use super::data_plane::peer_address_of;
use super::{LoopState, Server, now_ms};
use crate::agent_id::is_valid_agent_id;
use crate::peer_address::parse_peer_ip;
use crate::sodium::constant_time_eq;
use crate::store::AgentRecord;

const MAX_HOSTNAME_LEN: usize = 255;
const MAX_PLATFORM_LEN: usize = 64;
const MAX_ENROLL_TOKEN_LEN: usize = 256;
/// SEC-05: the most pending agents the queue holds.
const MAX_PENDING_AGENTS: usize = 1_000;
/// H-1 + SEC-05: per-agent and per-source rate limiting. Both maps are pruned
/// on every request so attacker-chosen ids cannot grow them without bound. The
/// per-source limit is milder than the per-agent one so fleets sharing a NAT
/// can still roll out together.
const ENROLL_RATE_LIMIT_MS: i64 = 10_000;
const ENROLL_PEER_RATE_LIMIT_MS: i64 = 1_000;
const RATE_ENTRY_TTL_MS: i64 = 60_000;

/// M-9: Z85 alphabet; a public key is exactly 40 characters of it.
const Z85_ALPHABET: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";

impl Server {
    /// Sends an enrollment error response.
    fn send_enroll_error(enroll: &zmq::Socket, reason: &str) -> anyhow::Result<()> {
        log::debug!("Sending enrollment error response reason={reason}");
        let response = EnrollResponse {
            approved: false,
            message: reason.to_string(),
            ..EnrollResponse::default()
        };
        let frame = Frame {
            frame_type: FrameType::EnrollResponse as u8,
            agent_id: String::new(),
            timestamp_ms: now_ms(),
            payload: pack(&response),
            ..Frame::default()
        };
        enroll.send(&proto::encode_frame(&frame)[..], 0)?;
        Ok(())
    }

    /// Drains one enrollment request from the REP socket and replies. Once a
    /// request is read, every path sends a reply (SEC-01), so the REP socket
    /// cannot stall. SEC-05: checks field formats, the enrollment token,
    /// per-agent and per-peer rate limits, and a cap on pending agents.
    /// SEC-06: an existing record's key is never replaced. The server key goes
    /// only to approved agents.
    pub(super) fn handle_enrollment(&self, state: &mut LoopState, enroll: &zmq::Socket) -> anyhow::Result<()> {
        let mut message = zmq::Message::new();
        // Poll-driven receive: use a non-blocking read. zmq_poll reported POLLIN,
        // but REP can still swallow a malformed envelope (no leading delimiter) at
        // the socket layer and leave nothing to deliver, so a blocking recv would
        // then wedge the single data-plane thread forever waiting for a message
        // that already arrived and was discarded (SEC-01 stall variant).
        match enroll.recv(&mut message, zmq::DONTWAIT) {
            Ok(()) => {}
            Err(zmq::Error::EAGAIN) => return Ok(()),
            Err(error) => return Err(error.into()),
        }

        // SEC-01: a REP socket may only send a reply after the LAST request
        // frame has been read; replying mid-message fails with EFSM. Drain any
        // trailing parts so the reply below can never hit that state, and
        // reject multipart requests outright.
        let mut multipart = false;
        while enroll.get_rcvmore()? {
            // Non-blocking: the next part is already buffered when rcvmore is
            // set. If the read fails anyway the request is truncated: reply
            // with an error rather than staying in the receive state.
            multipart = true;
            let mut extra = zmq::Message::new();
            match enroll.recv(&mut extra, zmq::DONTWAIT) {
                Ok(()) => {}
                Err(zmq::Error::EAGAIN) => break,
                Err(error) => return Err(error.into()),
            }
        }
        if multipart {
            log::warn!("Rejected multipart enrollment message size={}", message.len());
            return Self::send_enroll_error(enroll, "multipart enrollment not supported");
        }

        log::trace!("Enrollment message received size={}", message.len());

        // SEC-01: every failure path below must still answer: an unanswered REP
        // request wedges the socket state machine and stalls all future
        // enrollments, so a failure makes a best-effort error reply.
        if let Err(error) = self.answer_enrollment(state, enroll, &mut message) {
            log::error!("Enrollment handler error: {error}");
            if let Err(reply_error) = Self::send_enroll_error(enroll, "internal error") {
                log::error!("Enrollment error reply failed: {reply_error}");
            }
        }
        Ok(())
    }

    fn answer_enrollment(
        &self,
        state: &mut LoopState,
        enroll: &zmq::Socket,
        message: &mut zmq::Message,
    ) -> anyhow::Result<()> {
        let frame = match lossy::decode_frame(message) {
            Ok(decoded) => decoded.value,
            Err(error) => {
                log::warn!("Enrollment decode error: {error}");
                return Self::send_enroll_error(enroll, "bad frame");
            }
        };

        // #56: hostname and platform end up in the store and in JSON; the lossy
        // decoder has replaced any invalid UTF-8 in them.
        let request = match lossy::unpack::<EnrollRequest>(&frame.payload) {
            Ok(decoded) => decoded.value,
            Err(error) => {
                log::warn!("EnrollRequest unpack error: {error}");
                return Self::send_enroll_error(enroll, "bad payload");
            }
        };

        // SEC-05: every field below is attacker-controlled. Validate format
        // and bounds before touching storage, the rate-limit maps or the
        // log. agent_id doubles as a routing identity and DB key, so its
        // charset is deliberately strict.
        if !is_valid_agent_id(&request.agent_id) {
            log::warn!(
                "Enrollment rejected: invalid agent_id format length={}",
                request.agent_id.len()
            );
            return Self::send_enroll_error(enroll, "invalid agent_id");
        }
        let agent_id = request.agent_id.as_str();
        if request.hostname.is_empty() || request.hostname.len() > MAX_HOSTNAME_LEN {
            log::warn!(
                "Enrollment rejected: invalid hostname length={} agent_id={agent_id}",
                request.hostname.len()
            );
            return Self::send_enroll_error(enroll, "invalid hostname");
        }
        if request.platform.is_empty() || request.platform.len() > MAX_PLATFORM_LEN {
            log::warn!(
                "Enrollment rejected: invalid platform length={} agent_id={agent_id}",
                request.platform.len()
            );
            return Self::send_enroll_error(enroll, "invalid platform");
        }
        if request.enrollment_token.len() > MAX_ENROLL_TOKEN_LEN {
            log::warn!("Enrollment rejected: oversized enrollment token agent_id={agent_id}");
            return Self::send_enroll_error(enroll, "invalid enrollment token");
        }

        // M-9: Validate z85 public key: exactly 40 chars, z85 alphabet only.
        if request.curve_public_key_z85.len() != 40
            || !request.curve_public_key_z85.chars().all(|c| Z85_ALPHABET.contains(c))
        {
            log::warn!("Enrollment rejected: invalid public key format agent_id={agent_id}");
            return Self::send_enroll_error(enroll, "invalid public key");
        }

        // SEC-05: when a pre-shared enrollment token is configured, require
        // it on every request so arbitrary hosts cannot create pending
        // records at will.
        if !self.config.enrollment_token.is_empty()
            && !constant_time_eq(
                request.enrollment_token.as_bytes(),
                self.config.enrollment_token.as_bytes(),
            )
        {
            log::warn!("Enrollment rejected: bad enrollment token agent_id={agent_id}");
            return Self::send_enroll_error(enroll, "invalid enrollment token");
        }

        log::info!(
            "Enrollment request agent_id={agent_id} hostname={} platform={}",
            sanitize_log_text(&request.hostname),
            sanitize_log_text(&request.platform)
        );

        let enroll_now = now_ms();
        let raw_peer_address = peer_address_of(message);
        // Untrusted text until parsed: only a valid IP literal is stored.
        let peer_ip = parse_peer_ip(&raw_peer_address);
        // The per-source limit counts requests per address. libzmq 4.3.5
        // reports the peer's IP alone; keying on the parsed IP keeps the limit
        // per address even with a port, which would make every connection a
        // new source.
        let peer_address = if !peer_ip.is_empty() {
            peer_ip.clone()
        } else if raw_peer_address.is_empty() {
            "unknown".to_string()
        } else {
            raw_peer_address
        };

        state
            .enrollment_last_request_ms
            .retain(|_, last| enroll_now - *last <= RATE_ENTRY_TTL_MS);
        state
            .enrollment_peer_last_request_ms
            .retain(|_, last| enroll_now - *last <= RATE_ENTRY_TTL_MS);

        let last_enroll = *state
            .enrollment_last_request_ms
            .entry(agent_id.to_string())
            .or_insert(0);
        let peer_last_enroll = *state
            .enrollment_peer_last_request_ms
            .entry(peer_address.clone())
            .or_insert(0);
        if (last_enroll != 0 && enroll_now - last_enroll < ENROLL_RATE_LIMIT_MS)
            || (peer_last_enroll != 0 && enroll_now - peer_last_enroll < ENROLL_PEER_RATE_LIMIT_MS)
        {
            log::debug!("Enrollment rate-limited agent_id={agent_id}");
            return Self::send_enroll_error(enroll, "rate limited");
        }
        state
            .enrollment_last_request_ms
            .insert(agent_id.to_string(), enroll_now);
        state.enrollment_peer_last_request_ms.insert(peer_address, enroll_now);

        let mut approved = false;
        if let Some(mut existing) = self.store.get_agent(agent_id)? {
            if existing.rejected {
                super::notice(&format!("Rejected enrollment retry agent_id={agent_id}"));
                return Self::send_enroll_error(enroll, "rejected");
            }

            approved = existing.approved;
            if approved {
                // Issue #155: the approved key is the only one ZAP accepts for
                // this agent. Answering "approved" to a different key would
                // send the agent off to connect with a key that is refused for
                // ever, so refuse it here. Replacing a key is an administrator
                // action: delete the agent, then approve the new enrollment.
                if existing.curve_public_key_z85 != request.curve_public_key_z85 {
                    log::warn!("Enrollment refused: approved agent_id={agent_id} presented a different public key");
                    return Self::send_enroll_error(
                        enroll,
                        "public key mismatch: this agent is approved with another key; an administrator must delete \
                         the agent before a new key can enroll",
                    );
                }
                // SEC-06: an approved agent re-enrolling is answered but
                // nothing is updated. The record is authoritative; an
                // unauthenticated request must not refresh last_seen (which
                // would suppress dead-agent detection) or rewrite display
                // fields.
                log::debug!("Re-enrollment of already-approved agent_id={agent_id}");
            } else {
                // SEC-06: a pending record's public key is immutable from
                // first sight: overwriting it would let an attacker hijack
                // the pending slot before an admin approves it.
                if !existing.curve_public_key_z85.is_empty()
                    && existing.curve_public_key_z85 != request.curve_public_key_z85
                {
                    log::warn!("Enrollment public key mismatch for pending agent_id={agent_id}");
                    return Self::send_enroll_error(
                        enroll,
                        "public key mismatch: delete the pending record to enroll a new key",
                    );
                }
                existing.hostname.clone_from(&request.hostname);
                existing.platform.clone_from(&request.platform);
                if !peer_ip.is_empty() {
                    existing.ip_address.clone_from(&peer_ip);
                }
                self.store.upsert_agent(&existing)?;
            }
        } else {
            // SEC-05: bound the pending queue so enrollment floods cannot
            // create unbounded rows or bury real agents in the dashboard.
            if self.store.list_pending_agents()?.len() >= MAX_PENDING_AGENTS {
                log::warn!("Enrollment rejected: pending agent queue is full max={MAX_PENDING_AGENTS}");
                return Self::send_enroll_error(enroll, "pending queue full");
            }

            // A CURVE key identifies exactly one agent: ZAP binds each key to
            // a single agent_id. A second record with the same key could be
            // approved and rebind that key away from its owner, and revoking
            // the duplicate would cut the owner off.
            if !request.curve_public_key_z85.is_empty() {
                for other in self.store.list_agents()? {
                    if other.agent_id != agent_id && other.curve_public_key_z85 == request.curve_public_key_z85 {
                        log::warn!(
                            "Enrollment rejected: public key already enrolled by agent_id={}",
                            other.agent_id
                        );
                        return Self::send_enroll_error(enroll, "public key already enrolled by another agent");
                    }
                }
            }

            let first_seen = now_ms();
            self.store.upsert_agent(&AgentRecord {
                agent_id: agent_id.to_string(),
                hostname: request.hostname.clone(),
                platform: request.platform.clone(),
                curve_public_key_z85: request.curve_public_key_z85.clone(),
                approved: false,
                rejected: false,
                ip_address: peer_ip,
                first_seen,
                last_seen: first_seen,
                ..AgentRecord::default()
            })?;
            super::notice(&format!(
                "New agent: {agent_id} ({}/{}) - pending approval",
                sanitize_log_text(&request.hostname),
                sanitize_log_text(&request.platform)
            ));
        }

        let mut response = EnrollResponse {
            approved,
            message: if approved { "approved" } else { "pending approval" }.to_string(),
            ..EnrollResponse::default()
        };
        if approved && !self.config.server_public_key.is_empty() {
            response
                .server_public_key_z85
                .clone_from(&self.config.server_public_key);
            response.server_public_key_fingerprint = server_public_key_fingerprint(&self.config.server_public_key);
        }

        let reply = Frame {
            frame_type: FrameType::EnrollResponse as u8,
            agent_id: request.agent_id.clone(),
            timestamp_ms: now_ms(),
            payload: pack(&response),
            ..Frame::default()
        };
        enroll.send(&proto::encode_frame(&reply)[..], 0)?;
        log::debug!(
            "Enrollment response agent_id={agent_id} approved={} message={}",
            u8::from(response.approved),
            response.message
        );
        Ok(())
    }
}
