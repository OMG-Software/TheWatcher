//! The enrollment REP socket (port of `Server::handle_enrollment` of
//! `server/server.cpp`).
//!
//! It is the one deliberately unauthenticated surface: any host that can
//! reach it can send requests. Every field is attacker-controlled, so the
//! request is validated, then authenticated (by the key the agent was
//! approved with, or a tenant's token: two indexed reads), then rate-limited,
//! before anything is written. Only a request that authenticated counts
//! toward the limits, so junk from an address cannot hold back real agents
//! behind it, nor junk naming an agent_id that agent (ADR-0021).

use thewatcher::crypto::server_public_key_fingerprint;
use thewatcher::proto::{self, EnrollRequest, EnrollResponse, Frame, FrameType, lossy, pack};
use thewatcher::text_safety::sanitize_log_text;

use super::data_plane::peer_address_of;
use super::{LoopState, Server, now_ms};
use crate::agent_id::is_valid_agent_id;
use crate::peer_address::parse_peer_ip;
use crate::store::{AgentRecord, PendingWrite};

const MAX_HOSTNAME_LEN: usize = 255;
const MAX_PLATFORM_LEN: usize = 64;
const MAX_ENROLL_TOKEN_LEN: usize = 256;
/// SEC-05 and ADR-0021: the most pending agents each tenant's queue holds, so
/// one tenant cannot fill a queue the others share.
const MAX_PENDING_AGENTS: i64 = 1_000;

/// ADR-0021: the one answer for no token, an unknown token and a suspended
/// tenant's token, so a reply says nothing about which tokens exist.
const INVALID_TOKEN: &str = "invalid enrollment token";
/// An approved agent of a suspended tenant: not "rejected", which the agent
/// treats as final, so it keeps asking and is approved again once resumed.
const TENANT_SUSPENDED: &str = "this agent's tenant is suspended; waiting for it to be resumed";
/// The agent's record changed between the request's read and its write, on
/// this server or another sharing the database. Not "rejected": the agent asks
/// again, and the next request is answered from the record as it now is.
const RECORD_CHANGED: &str = "this agent's record changed while its request was handled; try again";
/// A pending or rejected agent asking with another tenant's token.
const OTHER_TENANT: &str = "this agent is enrolled in another tenant; an administrator must delete it there before it can enroll with this token";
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
    /// cannot stall. SEC-05: checks field formats, the enrollment token (the
    /// tenant's, ADR-0021, unless an approved agent presents its approved key),
    /// per-agent and per-peer rate limits, and each tenant's cap on pending
    /// agents.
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

        // ADR-0021: an approved agent is answered by its approved key whatever
        // token it sends. Agents enroll again on every start, and the tenant's
        // admins may have replaced the token it was installed with since; the
        // reply gives it nothing but the server's public key. Anything else
        // needs the token of a tenant that is not suspended, so arbitrary hosts
        // cannot create pending records at will (SEC-05), and the token alone
        // decides the tenant.
        let existing = self.store.get_agent(agent_id)?;
        let answered_by_key = existing
            .as_ref()
            .is_some_and(|agent| agent.approved && agent.curve_public_key_z85 == request.curve_public_key_z85);
        let tenant_id = match &existing {
            Some(agent) if answered_by_key => agent.tenant_id,
            _ => match self.token_tenant(&request.enrollment_token, agent_id)? {
                Some(tenant_id) => tenant_id,
                None => return Self::send_enroll_error(enroll, INVALID_TOKEN),
            },
        };

        log::info!(
            "Enrollment request agent_id={agent_id} tenant_id={tenant_id} hostname={} platform={}",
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
        if let Some(mut existing) = existing {
            if answered_by_key {
                // While its tenant is suspended its key is held in ZAP and its
                // frames are dropped, so it waits, and keeps asking, instead of
                // being sent to a connection that delivers nothing.
                if self.store.tenant_suspended(tenant_id)?.unwrap_or(true) {
                    log::info!("Enrollment held: agent_id={agent_id} belongs to suspended tenant_id={tenant_id}");
                    return Self::send_enroll_error(enroll, TENANT_SUSPENDED);
                }
                // SEC-06: an approved agent re-enrolling is answered but
                // nothing is updated. The record is authoritative; an
                // unauthenticated request must not refresh last_seen (which
                // would suppress dead-agent detection) or rewrite display
                // fields.
                approved = true;
                log::debug!("Re-enrollment of already-approved agent_id={agent_id}");
            } else if existing.tenant_id != tenant_id {
                // The token decides the tenant only for a new agent: a record
                // never moves, so another tenant's admins cannot take it over.
                log::warn!(
                    "Enrollment refused: agent_id={agent_id} is enrolled in tenant_id={} and asked with the token of \
                     tenant_id={tenant_id}",
                    existing.tenant_id
                );
                return Self::send_enroll_error(enroll, OTHER_TENANT);
            } else if existing.rejected {
                super::notice(&format!("Rejected enrollment retry agent_id={agent_id}"));
                return Self::send_enroll_error(enroll, "rejected");
            } else if existing.approved {
                // Issue #155: the approved key is the only one ZAP accepts for
                // this agent. Answering "approved" to a different key would
                // send the agent off to connect with a key that is refused for
                // ever, so refuse it here. Replacing a key is an administrator
                // action: delete the agent, then approve the new enrollment.
                log::warn!("Enrollment refused: approved agent_id={agent_id} presented a different public key");
                return Self::send_enroll_error(
                    enroll,
                    "public key mismatch: this agent is approved with another key; an administrator must delete the \
                     agent before a new key can enroll",
                );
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
                let written = self.store.upsert_pending_agent(&existing, &request.enrollment_token)?;
                if written != PendingWrite::Stored {
                    return Self::send_not_written(enroll, written, agent_id, tenant_id);
                }
            }
        } else {
            // SEC-05: bound the tenant's pending queue so enrollment floods
            // cannot create unbounded rows or bury real agents in the dashboard.
            if self.store.count_pending_agents(tenant_id)? >= MAX_PENDING_AGENTS {
                log::warn!(
                    "Enrollment rejected: the pending agent queue of tenant_id={tenant_id} is full \
                     max={MAX_PENDING_AGENTS}"
                );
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
            let record = AgentRecord {
                agent_id: agent_id.to_string(),
                tenant_id,
                hostname: request.hostname.clone(),
                platform: request.platform.clone(),
                curve_public_key_z85: request.curve_public_key_z85.clone(),
                approved: false,
                rejected: false,
                ip_address: peer_ip,
                first_seen,
                last_seen: first_seen,
                ..AgentRecord::default()
            };
            let written = self.store.upsert_pending_agent(&record, &request.enrollment_token)?;
            if written != PendingWrite::Stored {
                return Self::send_not_written(enroll, written, agent_id, tenant_id);
            }
            super::notice(&format!(
                "New agent: {agent_id} ({}/{}) in tenant_id={tenant_id} - pending approval",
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

    /// Answers a request whose pending record the store did not write
    /// (ADR-0021). A token replaced, or a tenant suspended, after the token
    /// was looked up is answered as any token that finds no tenant. A record
    /// that changed after the request read it (another tenant's now, approved,
    /// rejected or holding another key) is answered with [`RECORD_CHANGED`],
    /// and the agent's next request is answered from the record as it is.
    fn send_not_written(
        enroll: &zmq::Socket,
        written: PendingWrite,
        agent_id: &str,
        tenant_id: i64,
    ) -> anyhow::Result<()> {
        if written == PendingWrite::RecordChanged {
            log::warn!(
                "Enrollment not stored: the record of agent_id={agent_id} changed while it enrolled in \
                 tenant_id={tenant_id}"
            );
            return Self::send_enroll_error(enroll, RECORD_CHANGED);
        }
        log::warn!(
            "Enrollment rejected: the token of tenant_id={tenant_id} was replaced, or the tenant suspended, while \
             agent_id={agent_id} enrolled"
        );
        Self::send_enroll_error(enroll, INVALID_TOKEN)
    }

    /// The tenant whose enrollment token `token` is, if that tenant may enroll
    /// agents (ADR-0021). The token is looked up by its hash. `None` for no
    /// token, an unknown one and a suspended tenant's alike; only the server
    /// log says which, and never with the token.
    fn token_tenant(&self, token: &str, agent_id: &str) -> anyhow::Result<Option<i64>> {
        if token.is_empty() {
            log::warn!("Enrollment rejected: no enrollment token agent_id={agent_id}");
            return Ok(None);
        }
        match self.store.find_enrollment_tenant(token)? {
            None => {
                log::warn!("Enrollment rejected: unknown enrollment token agent_id={agent_id}");
                Ok(None)
            }
            Some(tenant) if tenant.suspended => {
                log::warn!(
                    "Enrollment rejected: the token of suspended tenant_id={} agent_id={agent_id}",
                    tenant.tenant_id
                );
                Ok(None)
            }
            Some(tenant) => Ok(Some(tenant.tenant_id)),
        }
    }
}
