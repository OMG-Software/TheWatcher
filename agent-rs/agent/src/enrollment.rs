//! Enrollment with the server and SEC-08 key pinning (port of
//! `agent/enrollment.cpp`).
//!
//! The agent sends an `ENROLL_REQUEST` (with the SEC-05 token) to the
//! server's enrollment port and asks again until the request is approved. The
//! enrollment socket is unauthenticated and unencrypted, so nothing in a reply
//! is trusted by default: an approval must carry a valid server key with a
//! matching fingerprint, and it may confirm a configured pin but never replace
//! one. The key is only stored once every check has passed.

use std::time::{Duration, Instant};

use thewatcher::config::AgentConfig;
use thewatcher::crypto::{self, z85_decode};
use thewatcher::proto::{EnrollRequest, EnrollResponse, Frame, FrameType, decode_frame, encode_frame, pack, unpack};
use thewatcher::stop::StopToken;
use thewatcher::sysinfo;

use crate::clock::unix_millis;
use crate::zmq_settings::{ENROLL_MAX_MESSAGE_BYTES, HANDSHAKE_IVL_MS, retry_on_eintr};

/// The longest uninterrupted wait for a reply: bounds how late a stop is noticed.
const STOP_CHECK_SLICE: Duration = Duration::from_millis(50);

/// Timers a test can shorten; production uses the defaults.
#[derive(Debug, Clone)]
pub struct EnrollTimings {
    /// How long to wait before asking again after a pending or missing reply.
    pub poll_interval: Duration,
    /// How long to wait for one reply.
    pub recv_timeout: Duration,
}

impl Default for EnrollTimings {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(10),
            recv_timeout: Duration::from_secs(5),
        }
    }
}

/// How an enrollment that did not fail ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollOutcome {
    /// Approved; the server key pin is stored in the config unless insecure
    /// mode accepted a reply without one.
    Approved,
    /// A stop was requested before approval.
    Stopped,
}

/// Why enrollment gave up. The texts are the C++ agent's.
#[derive(Debug, thiserror::Error)]
pub enum EnrollError {
    #[error("Enrollment rejected: {0}")]
    Rejected(String),
    #[error("Approved enrollment response missing server key pin")]
    MissingServerKeyPin,
    #[error("Enrollment server key is not a valid CURVE public key")]
    InvalidServerKey,
    #[error("Enrollment server key fingerprint does not match public key")]
    FingerprintMismatch,
    #[error("Enrollment server key does not match configured key")]
    ConfiguredKeyMismatch,
    #[error("Pinned server fingerprint mismatch")]
    PinnedFingerprintMismatch,
}

/// Asks the server to approve this agent, until it does or `stop` fires.
///
/// Send failures, receive timeouts and malformed replies are retried, each on
/// a new REQ socket (issues #86, #160). A reply of "pending" is asked again
/// after `timings.poll_interval`. Fails if the server rejects the agent or
/// the approval breaks a SEC-08 rule; on success stores the server key and
/// fingerprint in `config`.
pub fn enroll(
    config: &mut AgentConfig,
    ctx: &zmq::Context,
    stop: &StopToken,
    timings: &EnrollTimings,
) -> Result<EnrollOutcome, EnrollError> {
    log::info!(
        "Enrollment started agent_id={} endpoint={} poll_interval={}",
        config.agent_id,
        config.enrollment_address,
        timings.poll_interval.as_secs()
    );

    let request = EnrollRequest {
        agent_id: config.agent_id.clone(),
        hostname: sysinfo::hostname(),
        platform: sysinfo::platform_string(),
        curve_public_key_z85: config.agent_public_key.clone(),
        enrollment_token: config.enrollment_token.clone(),
    };
    log::debug!(
        "Enrollment request prepared hostname={} platform={} public_key={}",
        request.hostname,
        request.platform,
        request.curve_public_key_z85
    );
    let encoded = encode_frame(&Frame {
        frame_type: FrameType::EnrollRequest as u8,
        agent_id: config.agent_id.clone(),
        timestamp_ms: unix_millis(),
        payload: pack(&request),
        ..Frame::default()
    });

    while !stop.stop_requested() {
        let Some(reply) = request_enrollment(config, ctx, stop, &encoded, timings.recv_timeout) else {
            log::debug!(
                "No usable enrollment reply; retrying in {} seconds",
                timings.poll_interval.as_secs()
            );
            stop.wait_for(timings.poll_interval);
            continue;
        };
        log::debug!(
            "Enrollment response approved={} message={}",
            reply.approved,
            reply.message
        );

        if reply.approved {
            accept_approval(config, &reply)?;
            log::info!("Enrollment approved");
            return Ok(EnrollOutcome::Approved);
        }
        if reply.message.contains("rejected") {
            log::warn!("Enrollment rejected message={}", reply.message);
            return Err(EnrollError::Rejected(reply.message));
        }
        log::info!(
            "Enrollment pending; retrying in {} seconds",
            timings.poll_interval.as_secs()
        );
        stop.wait_for(timings.poll_interval);
    }

    log::warn!("Enrollment stopped before approval");
    Ok(EnrollOutcome::Stopped)
}

/// SEC-08: checks an approved reply against the rules and stores its key.
///
/// The reply travels on the unauthenticated REP socket, so an approval must
/// present a key plus a matching fingerprint. A keyless reply is a hard error
/// unless the operator explicitly opted into insecure mode: the data plane is
/// never silently downgraded to plaintext.
fn accept_approval(config: &mut AgentConfig, reply: &EnrollResponse) -> Result<(), EnrollError> {
    if reply.server_public_key_z85.is_empty() || reply.server_public_key_fingerprint.is_empty() {
        if !config.allow_insecure && !config.allow_insecure_cli {
            log::warn!("Approved enrollment response did not include a server key pin");
            return Err(EnrollError::MissingServerKeyPin);
        }
        log::warn!("Insecure mode: enrollment approved without server key; data socket encryption is disabled");
        return Ok(());
    }

    // The key is attacker-controlled text that ends up in the config file:
    // it must be exactly 40 Z85 characters decoding to a 32-byte key (#148).
    if z85_decode(&reply.server_public_key_z85).is_err() {
        log::warn!("Enrollment server key is not a valid Z85 CURVE public key");
        return Err(EnrollError::InvalidServerKey);
    }

    let calculated = crypto::server_public_key_fingerprint(&reply.server_public_key_z85);
    if calculated != reply.server_public_key_fingerprint {
        log::warn!(
            "Enrollment server key fingerprint mismatch calculated={calculated} received={}",
            reply.server_public_key_fingerprint
        );
        return Err(EnrollError::FingerprintMismatch);
    }

    // A configured server key is a pin, not a default: the unauthenticated
    // reply must confirm it, never replace it.
    if !config.server_public_key.is_empty() && config.server_public_key != reply.server_public_key_z85 {
        log::warn!(
            "Pinned server key mismatch pinned={} received={}",
            config.server_public_key,
            reply.server_public_key_z85
        );
        return Err(EnrollError::ConfiguredKeyMismatch);
    }
    if !config.server_public_key_fingerprint.is_empty()
        && config.server_public_key_fingerprint != reply.server_public_key_fingerprint
    {
        log::warn!(
            "Pinned server fingerprint mismatch pinned={} received={}",
            config.server_public_key_fingerprint,
            reply.server_public_key_fingerprint
        );
        return Err(EnrollError::PinnedFingerprintMismatch);
    }

    config.server_public_key.clone_from(&reply.server_public_key_z85);
    config
        .server_public_key_fingerprint
        .clone_from(&reply.server_public_key_fingerprint);
    Ok(())
}

/// One request/reply exchange on a fresh REQ socket.
///
/// A REQ socket that has sent without receiving a reply, or received a bad
/// one, cannot send again (`EFSM`), so every attempt gets its own socket
/// instead of reusing one with `ZMQ_REQ_RELAXED`. That also drops any stale
/// reply a late server sends to an earlier attempt. Returns the decoded
/// reply, or `None` after logging why there is none (send failure, timeout,
/// stop, or a reply that does not decode: the reply comes from an
/// unauthenticated peer, so a malformed one is retried, never fatal, #160).
fn request_enrollment(
    config: &AgentConfig,
    ctx: &zmq::Context,
    stop: &StopToken,
    encoded: &[u8],
    recv_timeout: Duration,
) -> Option<EnrollResponse> {
    match exchange(config, ctx, stop, encoded, recv_timeout) {
        Ok(Some(bytes)) => match decode_reply(&bytes) {
            Ok(reply) => Some(reply),
            Err(error) => {
                log::warn!("Enrollment attempt failed: {error}");
                None
            }
        },
        Ok(None) => {
            log::debug!("Enrollment response timed out");
            None
        }
        Err(error) => {
            log::warn!("Enrollment attempt failed: {error}");
            None
        }
    }
}

fn decode_reply(bytes: &[u8]) -> Result<EnrollResponse, thewatcher::proto::ProtoError> {
    let frame = decode_frame(bytes)?;
    unpack(&frame.payload)
}

/// Sends `encoded` and waits for the raw reply. `Ok(None)` means the wait
/// timed out or a stop was requested.
fn exchange(
    config: &AgentConfig,
    ctx: &zmq::Context,
    stop: &StopToken,
    encoded: &[u8],
    recv_timeout: Duration,
) -> zmq::Result<Option<Vec<u8>>> {
    let timeout_ms = i32::try_from(recv_timeout.as_millis()).unwrap_or(i32::MAX);
    let req = ctx.socket(zmq::REQ)?;
    req.set_linger(0)?;
    req.set_rcvtimeo(timeout_ms)?;
    req.set_sndtimeo(timeout_ms)?;
    // SEC-02: enrollment replies are tiny; reject anything oversize at the
    // socket layer and bound the handshake against a stalling server.
    req.set_maxmsgsize(ENROLL_MAX_MESSAGE_BYTES)?;
    req.set_handshake_ivl(HANDSHAKE_IVL_MS)?;
    req.connect(&config.enrollment_address)?;

    log::trace!("Sending enrollment request to {}", config.enrollment_address);
    retry_on_eintr(|| req.send(encoded, 0))?;
    recv_unless_stopped(&req, stop, recv_timeout)
}

/// Receives one message, waiting at most `timeout` and giving up early once
/// `stop` fires. Polls in short slices so a stop is noticed within one slice.
fn recv_unless_stopped(socket: &zmq::Socket, stop: &StopToken, timeout: Duration) -> zmq::Result<Option<Vec<u8>>> {
    let deadline = Instant::now() + timeout;
    while !stop.stop_requested() {
        let mut items = [socket.as_poll_item(zmq::POLLIN)];
        retry_on_eintr(|| zmq::poll(&mut items, STOP_CHECK_SLICE.as_millis() as i64))?;
        if items[0].is_readable() {
            match retry_on_eintr(|| socket.recv_bytes(zmq::DONTWAIT)) {
                Ok(bytes) => return Ok(Some(bytes)),
                Err(zmq::Error::EAGAIN) => {}
                Err(error) => return Err(error),
            }
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Ok(None)
}
