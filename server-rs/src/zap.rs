//! The ZAP (ZeroMQ Authentication Protocol) handler (port of
//! `server/zap_handler.hpp` and `server/zap_handler.cpp`).
//!
//! libzmq asks the handler bound to `inproc://zeromq.zap.01` whether to admit
//! each new peer. The handler approves CURVE peers whose public key is in its
//! approved set and reports the agent the key is bound to as the ZAP
//! `user_id`, which libzmq then stamps on every message from that peer as the
//! `User-Id` metadata property.
//!
//! Where Rust differs from the C++: the socket is bound by [`ZapHandler::new`]
//! itself (the C++ bound it on the handler's thread, so a handshake that began
//! right after construction could race the bind), and a failed bind is an
//! error instead of a crash of the thread.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;

use thewatcher::crypto::z85_encode;
use thewatcher_host::zmq_settings::retry_on_eintr;

/// The inproc endpoint libzmq consults for authentication.
const ZAP_ENDPOINT: &str = "inproc://zeromq.zap.01";

/// How long the loop waits for a request before it checks whether it was asked to stop.
const POLL_INTERVAL_MS: i64 = 100;

/// The ZAP user_id of an authenticated CURVE session (issue #144). libzmq
/// stamps it once, at the handshake, so it carries both the agent_id and the
/// key the session was authenticated with. The server compares the key with
/// the agent's current record on every frame, so a session opened with a key
/// that was later deleted or replaced stops being accepted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionIdentity {
    pub agent_id: String,
    pub generation: u64,
    pub key_z85: String,
}

/// `"<agent_id>:<generation>:<z85 key>"`. agent_id (letters, digits and
/// "._-") and generation (decimal digits) never contain ':', but the Z85
/// alphabet does, so the key goes last and takes everything after the second
/// ':'.
pub fn make_session_identity(agent_id: &str, generation: u64, key_z85: &str) -> String {
    format!("{agent_id}:{generation}:{key_z85}")
}

/// Splits a user_id made by [`make_session_identity`]. `None` when it has no
/// agent_id, generation or key (for example the empty user_id of an unbound
/// key) or the generation is not a plain decimal number.
pub fn parse_session_identity(user_id: &str) -> Option<SessionIdentity> {
    let first = user_id.find(':')?;
    if first == 0 {
        return None;
    }
    let second = first + 1 + user_id[first + 1..].find(':')?;
    if second == first + 1 || second + 1 == user_id.len() {
        return None;
    }
    // Plain decimal digits only: `str::parse` would also take a leading '+',
    // which `std::from_chars` (the C++ parser) does not.
    let digits = &user_id[first + 1..second];
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(SessionIdentity {
        agent_id: user_id[..first].to_string(),
        generation: digits.parse().ok()?,
        key_z85: user_id[second + 1..].to_string(),
    })
}

#[derive(Debug, Clone)]
struct Binding {
    agent_id: String,
    generation: u64,
    /// Held while the agent's tenant is suspended (ADR-0018): the key is not
    /// accepted, but its generation is kept, so the agent's open sessions are
    /// current again once the tenant is resumed.
    held: bool,
}

impl Binding {
    /// Whether the key is accepted: approved and not held.
    fn accepted(&self) -> bool {
        !self.held
    }
}

#[derive(Debug)]
struct Keys {
    /// z85 key -> binding
    approved: HashMap<String, Binding>,
    next_generation: u64,
}

/// What the loop is told about every request it answers, for the logs.
struct Verdict {
    allow: bool,
    user_id: String,
}

/// The key set and the stop flag, shared with the handler's thread.
struct Inner {
    keys: RwLock<Keys>,
    stop: AtomicBool,
}

/// Runs the ZAP handler on a background thread. Approves CURVE connections
/// whose z85 public key is in the approved set and reports the bound agent_id
/// and key as the ZAP user_id (see [`SessionIdentity`]).
///
/// Share it as `Arc<ZapHandler>`: every method takes `&self`, and the key set
/// sits behind a read-write lock that is only ever held by a guard. Dropping
/// the handler (or [`ZapHandler::stop`]) stops and joins the thread.
pub struct ZapHandler {
    inner: Arc<Inner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl ZapHandler {
    /// Binds `inproc://zeromq.zap.01` in `ctx` and starts answering requests.
    /// Fails when the endpoint cannot be bound (another handler already holds
    /// it in this context).
    pub fn new(ctx: &zmq::Context) -> Result<Self, zmq::Error> {
        let socket = ctx.socket(zmq::REP)?;
        socket.set_linger(0)?;
        socket.bind(ZAP_ENDPOINT)?;
        log::debug!("ZAP handler bound to {ZAP_ENDPOINT}");

        let inner = Arc::new(Inner {
            keys: RwLock::new(Keys {
                approved: HashMap::new(),
                next_generation: 1,
            }),
            stop: AtomicBool::new(false),
        });
        let thread_inner = Arc::clone(&inner);
        let spawned = std::thread::Builder::new()
            .name("zap".to_string())
            .spawn(move || run(&socket, &thread_inner))
            .map_err(|_| zmq::Error::EFAULT)?;
        Ok(Self {
            inner,
            thread: Mutex::new(Some(spawned)),
        })
    }

    /// Registers an approved key. `agent_id` becomes the authenticated
    /// identity for peers using this key; an empty `agent_id` leaves the key
    /// approved but without a bound identity.
    ///
    /// Binding the agent its key is already bound to keeps the generation, so
    /// its live sessions stay valid: a second approve changes nothing, and a
    /// key held for a suspended tenant is accepted again when it is resumed.
    pub fn add_key(&self, z85_key: &str, agent_id: &str) {
        let mut keys = self.inner.keys.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = keys.approved.get_mut(z85_key)
            && existing.agent_id == agent_id
        {
            if existing.held {
                existing.held = false;
                log::debug!("ZAP key released bound_agent_id={agent_id}");
            }
            return;
        }
        // A fresh approval gets a fresh generation, so a session opened before
        // the key was removed (agent deleted, then approved again with the same
        // key) does not come back to life (#183).
        let generation = keys.next_generation;
        keys.next_generation += 1;
        keys.approved.insert(
            z85_key.to_string(),
            Binding {
                agent_id: agent_id.to_string(),
                generation,
                held: false,
            },
        );
        log::debug!(
            "ZAP key added approved_key_count={} bound_agent_id={agent_id}",
            keys.approved.len()
        );
    }

    pub fn remove_key(&self, z85_key: &str) {
        let mut keys = self.inner.keys.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        keys.approved.remove(z85_key);
        log::debug!("ZAP key removed approved_key_count={}", keys.approved.len());
    }

    /// Removes `z85_key` only while it is bound to `agent_id`, and says whether
    /// it was. A record that merely shares the key (a legacy duplicate that was
    /// never approved) does not own it, so deleting that record must not cut
    /// off the approved agent the key is bound to.
    pub fn remove_key_bound_to(&self, z85_key: &str, agent_id: &str) -> bool {
        let mut keys = self.inner.keys.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let bound = keys
            .approved
            .get(z85_key)
            .is_some_and(|binding| binding.agent_id == agent_id);
        if bound {
            keys.approved.remove(z85_key);
            log::debug!("ZAP key removed approved_key_count={}", keys.approved.len());
        }
        bound
    }

    /// Stops accepting `z85_key` while its agent's tenant is suspended, only
    /// while it is bound to `agent_id`, and says whether it was. Unlike
    /// [`ZapHandler::remove_key_bound_to`], the binding and its generation are
    /// kept: new handshakes are refused and open sessions' frames are dropped
    /// until [`ZapHandler::add_key`] binds the same agent again, which makes
    /// those sessions current again. Deleting the agent removes the held key,
    /// so a later approval still gets a new generation (#183).
    pub fn hold_key_bound_to(&self, z85_key: &str, agent_id: &str) -> bool {
        let mut keys = self.inner.keys.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        match keys.approved.get_mut(z85_key) {
            Some(binding) if binding.agent_id == agent_id => {
                binding.held = true;
                log::debug!("ZAP key held bound_agent_id={agent_id}");
                true
            }
            _ => false,
        }
    }

    /// Whether the key is approved and not held.
    pub fn has_key(&self, z85_key: &str) -> bool {
        let keys = self.inner.keys.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        keys.approved.get(z85_key).is_some_and(Binding::accepted)
    }

    /// The agent_id bound to an approved key, or `None` when the key is
    /// unknown, held, or was added without an identity.
    pub fn user_id_for_key(&self, z85_key: &str) -> Option<String> {
        let keys = self.inner.keys.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        keys.approved
            .get(z85_key)
            .filter(|binding| binding.accepted() && !binding.agent_id.is_empty())
            .map(|binding| binding.agent_id.clone())
    }

    /// The approval generation of an approved key: it changes whenever the
    /// key is approved afresh (added after being removed, or for another
    /// agent_id) and stays the same when the same binding is added again.
    /// `None` when the key is not approved or is held. Sessions opened under
    /// an older generation are stale (#183).
    pub fn generation_for_key(&self, z85_key: &str) -> Option<u64> {
        let keys = self.inner.keys.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        keys.approved
            .get(z85_key)
            .filter(|binding| binding.accepted())
            .map(|binding| binding.generation)
    }

    /// Asks the thread to stop and waits for it. Harmless when already stopped.
    pub fn stop(&self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        let handle = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle
            && handle.thread().id() != std::thread::current().id()
            && handle.join().is_err()
        {
            log::warn!("ZAP handler thread ended with a panic");
        }
    }
}

impl Inner {
    /// The verdict for a ZAP request's frames (version, request_id, domain,
    /// address, identity, mechanism, credentials...). Accepts a CURVE peer
    /// only if its key is approved, and returns the bound agent_id as user_id
    /// (SEC-04). Accepts NULL peers for the enrollment socket. Any other or
    /// malformed request is denied with 400.
    fn decide(&self, parts: &[Vec<u8>]) -> Verdict {
        let mut verdict = Verdict {
            allow: false,
            user_id: String::new(),
        };
        // Minimum 7 frames for CURVE: version,req_id,domain,addr,identity,mechanism,key
        if parts.len() < 7 {
            log::warn!("Malformed ZAP request part_count={}", parts.len());
            return verdict;
        }
        let mechanism = String::from_utf8_lossy(&parts[5]);
        log::trace!("ZAP request mechanism={mechanism} part_count={}", parts.len());
        if mechanism == "CURVE" && parts[6].len() == 32 {
            // Raw 32-byte key: encode to z85 for comparison.
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&parts[6]);
            let z85 = z85_encode(&raw);
            let keys = self.keys.read().unwrap_or_else(|poisoned| poisoned.into_inner());
            // A held key (its tenant is suspended) is refused like an unknown one.
            let binding = keys.approved.get(&z85).filter(|binding| binding.accepted());
            verdict.allow = binding.is_some();
            // Issue #144: the identity names the key too, so the server can
            // tell a session of a replaced key from the current one.
            if let Some(binding) = binding
                && !binding.agent_id.is_empty()
            {
                verdict.user_id = make_session_identity(&binding.agent_id, binding.generation, &z85);
            }
            log::trace!(
                "ZAP CURVE lookup approved={} bound={}",
                u8::from(verdict.allow),
                u8::from(!verdict.user_id.is_empty())
            );
        } else if mechanism == "NULL" {
            // The enrollment REP socket deliberately uses the NULL security
            // mechanism so unenrolled agents can reach it without a key. ZMQ
            // enforces curve_server=true on the ROUTER (data plane) socket at
            // the transport layer before ZAP is consulted, so NULL-mechanism
            // clients cannot reach the data plane regardless of this allow here.
            verdict.allow = true;
            log::trace!("ZAP NULL mechanism allowed");
        }
        verdict
    }
}

impl Drop for ZapHandler {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Reads one multipart request. Returns `None` when nothing was received
/// (the context is terminating, or the poll timed out).
fn receive(socket: &zmq::Socket) -> Option<Vec<Vec<u8>>> {
    let mut parts = Vec::new();
    while let Ok(part) = retry_on_eintr(|| socket.recv_bytes(0)) {
        parts.push(part);
        if !matches!(socket.get_rcvmore(), Ok(true)) {
            break;
        }
    }
    if parts.is_empty() { None } else { Some(parts) }
}

/// Answers ZAP requests on the bound socket until stopped.
fn run(socket: &zmq::Socket, inner: &Inner) {
    loop {
        if inner.stop.load(Ordering::SeqCst) {
            return;
        }
        let poll_result = {
            let mut items = [socket.as_poll_item(zmq::POLLIN)];
            retry_on_eintr(|| zmq::poll(&mut items, POLL_INTERVAL_MS)).map(|_| items[0].is_readable())
        };
        let readable = match poll_result {
            Ok(readable) => readable,
            Err(zmq::Error::ETERM) => return,
            Err(error) => {
                log::warn!("ZAP poll failed: {error}");
                std::thread::sleep(std::time::Duration::from_millis(POLL_INTERVAL_MS as u64));
                continue;
            }
        };
        if !readable {
            continue;
        }

        // Nothing was received (e.g. the context is terminating): there is no
        // request to answer.
        let Some(parts) = receive(socket) else {
            continue;
        };
        let verdict = inner.decide(&parts);

        // ZAP reply: version, request_id, status_code, status_text, user_id, metadata
        // SEC-04, #144: user_id carries the agent_id and key the CURVE peer is
        // bound to; the server reads it back as the "User-Id" metadata on every
        // message from this peer and treats it as the authoritative identity.
        // A malformed request may have no request_id frame; reply with an
        // empty one instead of reading past the end of `parts`, so the REP
        // socket still completes its request/reply cycle.
        let request_id: &[u8] = parts.get(1).map_or(&[], Vec::as_slice);
        let (status_code, status_text): (&[u8], &[u8]) = if verdict.allow {
            (b"200", b"OK")
        } else {
            log::warn!("Rejected unapproved CURVE key");
            (b"400", b"Not authorized")
        };
        let reply: [&[u8]; 6] = [
            b"1.0",
            request_id,
            status_code,
            status_text,
            verdict.user_id.as_bytes(), // user_id
            b"",                        // metadata
        ];
        if let Err(error) = socket.send_multipart(reply, 0) {
            if error == zmq::Error::ETERM {
                return;
            }
            log::warn!("ZAP reply failed: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_an_identity_when_made_and_parsed_then_all_three_parts_round_trip() {
        // GIVEN an agent_id, a generation and a key
        let key = "A".repeat(40);
        // WHEN an identity is made and parsed back
        let parsed = parse_session_identity(&make_session_identity("agent-alpha", 7, &key));
        // THEN all three parts round-trip
        assert_eq!(
            parsed,
            Some(SessionIdentity {
                agent_id: "agent-alpha".into(),
                generation: 7,
                key_z85: key
            })
        );
    }

    #[test]
    fn given_a_plus_sign_in_the_generation_when_parsed_then_it_is_refused_like_from_chars() {
        // GIVEN a user_id whose generation carries a sign
        // WHEN it is parsed
        // THEN it does not parse
        assert_eq!(parse_session_identity("agent:+1:key"), None);
        assert_eq!(parse_session_identity("agent:-1:key"), None);
    }
}
