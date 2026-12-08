//! The running agent: data-plane connection, IO, collection and heartbeat
//! threads (port of `agent/agent.*`).
//!
//! Threading model (issues #83, #87, #89):
//!  - the IO thread is the only user of the DEALER socket and never blocks:
//!    sends are non-blocking and the outbox lock is never held across a
//!    ZeroMQ call;
//!  - the collection thread is the sole owner of the collectors; the IO thread
//!    posts requests that it applies between collection passes;
//!  - the heartbeat thread sends heartbeats and config requests on their own
//!    timers, recomputing deadlines from the current settings each slice;
//!  - one `StopSource`, created before the agent and never reset, stops
//!    everything, so a stop requested at any moment is never lost.
//!
//! Every thread is joined by `Drop`; none is detached.

mod collection;
mod heartbeat;
mod io;
mod mailbox;
mod shared;

use std::any::Any;
use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::Context as _;
use thewatcher::config::AgentConfig;
use thewatcher::crypto::z85_decode;
use thewatcher::limits::{
    COLLECTION_INTERVAL_RANGE, HEARTBEAT_INTERVAL_RANGE, PROCESS_LIMIT_RANGE, SettingRange, check_setting,
};
use thewatcher::stop::StopSource;

use crate::enrollment::{EnrollOutcome, EnrollTimings, enroll};
use crate::zmq_settings::{DATA_PLANE_MAX_MESSAGE_BYTES, HANDSHAKE_IVL_MS, apply_connection_liveness};
use io::Io;
use shared::Shared;

/// Pending frames are dropped after this long at shutdown (`ZMQ_LINGER`).
const LINGER_MS: i32 = 250;
/// The inproc endpoint of the dealer's connection monitor. Each agent has its
/// own ZeroMQ context, so the name is free.
const MONITOR_ENDPOINT: &str = "inproc://thewatcher-agent-dealer-monitor";

/// Tunables that tests shorten; production uses the defaults.
#[derive(Debug, Clone)]
pub struct AgentTimings {
    /// How often the agent asks the server for its configuration, independent
    /// of the collection interval and of pause (issue #89).
    pub config_poll_interval: Duration,
    /// Enrollment retry and receive timers.
    pub enrollment: EnrollTimings,
}

impl Default for AgentTimings {
    fn default() -> Self {
        Self {
            config_poll_interval: Duration::from_secs(10),
            enrollment: EnrollTimings::default(),
        }
    }
}

pub struct Agent {
    config: AgentConfig,
    timings: AgentTimings,
    shared: Arc<Shared>,
    ctx: zmq::Context,
    /// Joined by `Drop`, in this order.
    threads: Vec<JoinHandle<()>>,
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent")
            .field("agent_id", &self.config.agent_id)
            .field("threads", &self.threads.len())
            .finish_non_exhaustive()
    }
}

/// Fails naming the config key if `value` is outside `range`.
fn validate_setting(key: &str, value: i32, range: SettingRange) -> anyhow::Result<()> {
    match check_setting(key, i64::from(value), range) {
        None => Ok(()),
        Some(reason) => Err(anyhow::anyhow!(reason)),
    }
}

impl Agent {
    /// Fails if an interval or the process limit is out of range
    /// (`thewatcher::limits`). `stop` is the source `stop` requests on and
    /// that every thread watches: a stop requested on it before or after
    /// `start` ends the agent.
    pub fn new(config: AgentConfig, timings: AgentTimings, stop: StopSource) -> anyhow::Result<Self> {
        validate_setting(
            "COLLECTION_INTERVAL",
            config.collection_interval,
            COLLECTION_INTERVAL_RANGE,
        )?;
        validate_setting(
            "HEARTBEAT_INTERVAL",
            config.heartbeat_interval,
            HEARTBEAT_INTERVAL_RANGE,
        )?;
        validate_setting("PROCESS_LIMIT", config.process_limit, PROCESS_LIMIT_RANGE)?;

        let shared = Arc::new(Shared::new(
            config.agent_id.clone(),
            timings.config_poll_interval,
            stop,
            config.collection_interval,
            config.heartbeat_interval,
            config.process_limit,
        ));
        log::debug!(
            "Agent constructed id={} interval={} heartbeat_interval={} process_limit={}",
            config.agent_id,
            config.collection_interval,
            config.heartbeat_interval,
            config.process_limit
        );
        Ok(Self {
            config,
            timings,
            shared,
            ctx: zmq::Context::new(),
            threads: Vec::new(),
        })
    }

    /// Enrolls with the server, then configures the DEALER socket and starts
    /// the IO, collection and heartbeat threads. Returns without connecting if
    /// a stop was requested first, also during enrollment. Fails if enrollment
    /// fails (SEC-08) or the socket cannot be set up. Persists the enrolled
    /// key pin to the config file. Applies the SEC-02 socket limits and uses
    /// CURVE only when a server key is known.
    pub fn start(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(self.threads.is_empty(), "The agent is already started");
        // The stop state is never reset here: a signal that arrived before
        // start() (issue #83) must still win.
        if self.stop_requested() {
            log::info!("Stop requested before start");
            return Ok(());
        }
        log::info!("Starting enrollment with {}", self.config.enrollment_address);
        let outcome = enroll(
            &mut self.config,
            &self.ctx,
            &self.shared.stop_token(),
            &self.timings.enrollment,
        )?;
        if outcome == EnrollOutcome::Stopped || self.stop_requested() {
            log::info!("Enrollment stopped before data connection");
            return Ok(());
        }
        if !self.config.config_path.is_empty() {
            log::debug!("Persisting enrolled server key pin to {}", self.config.config_path);
            self.config
                .save(Path::new(&self.config.config_path))
                .context("Cannot persist the enrolled server key pin")?;
        }
        log::info!("Enrollment approved - connecting to {}", self.config.server_address);

        let (dealer, monitor) = self.connect_dealer()?;
        // All threads are created before start() returns; `stop` only touches
        // the shared stop source and so cannot race with these.
        let io = Io::new(Arc::clone(&self.shared), dealer, monitor);
        self.spawn("thewatcher-io", move || io.run())?;
        let shared = Arc::clone(&self.shared);
        self.spawn("thewatcher-collect", move || collection::run(&shared))?;
        let shared = Arc::clone(&self.shared);
        self.spawn("thewatcher-heartbeat", move || heartbeat::run(&shared))?;
        Ok(())
    }

    /// Requests a stop of enrollment and every thread. Safe from any thread,
    /// including the agent's own IO thread; never joins. `Drop` joins.
    pub fn stop(&self) {
        self.shared.request_stop();
        log::debug!("Stop requested");
    }

    /// True once a stop was requested, by `stop`, the shared `StopSource` or a
    /// `DISCONNECT` command. The process owner polls this to exit.
    pub fn stop_requested(&self) -> bool {
        self.shared.stop.stop_requested()
    }

    /// True while the data-plane handshake with the server is complete.
    pub fn connected(&self) -> bool {
        self.shared.connected.load(Ordering::SeqCst)
    }

    /// Why the agent stopped itself, when a worker thread failed (a panic, or
    /// sockets the IO thread can no longer poll); `None` after a normal stop.
    /// The process owner exits with a failure status when this is set.
    pub fn failure(&self) -> Option<String> {
        self.shared.failure()
    }

    /// Creates the DEALER (and its monitor) and starts connecting.
    fn connect_dealer(&self) -> anyhow::Result<(zmq::Socket, Option<zmq::Socket>)> {
        let dealer = self.ctx.socket(zmq::DEALER)?;
        // Set before any connect so a destroyed agent never waits on pending frames.
        dealer.set_linger(LINGER_MS)?;
        // Issue #141: no explicit routing id. The server's ROUTER generates
        // one and learns it from this agent's authenticated frames. A fixed id
        // equal to the agent id could be claimed first by another peer.
        // SEC-02: reject oversize server replies at the socket layer and bound
        // the connection handshake.
        dealer.set_maxmsgsize(DATA_PLANE_MAX_MESSAGE_BYTES)?;
        dealer.set_handshake_ivl(HANDSHAKE_IVL_MS)?;
        // Queue only on completed connections: with no server a send reports
        // "would block" and the bounded outbox absorbs the frames, instead of
        // ZeroMQ buffering up to its high-water mark.
        dealer.set_immediate(true)?;
        // Issue #143: notice a vanished server and let the server notice this
        // agent (ZMTP heartbeats plus TCP keepalive; detects half-open links).
        apply_connection_liveness(&dealer)?;
        if self.config.server_public_key.is_empty() {
            log::warn!("Server public key is empty; data socket CURVE encryption is disabled");
        } else {
            log::debug!("Configuring DEALER socket with CURVE keys");
            let server_key = z85_decode(&self.config.server_public_key).context("The server public key is invalid")?;
            let public_key = z85_decode(&self.config.agent_public_key).context("The agent public key is invalid")?;
            let secret_key = z85_decode(&self.config.agent_secret_key).context("The agent secret key is invalid")?;
            dealer.set_curve_serverkey(&server_key)?;
            dealer.set_curve_publickey(&public_key)?;
            dealer.set_curve_secretkey(&secret_key)?;
        }

        // Track the real connection state (issue #89) through a socket monitor.
        let monitor = match self.attach_monitor(&dealer) {
            Ok(monitor) => Some(monitor),
            Err(error) => {
                // Without events fall back to "connected once connect() was called".
                log::warn!("Socket monitor unavailable ({error}); assuming connected");
                self.shared.connected.store(true, Ordering::SeqCst);
                None
            }
        };

        dealer.connect(&self.config.server_address)?;
        log::debug!("Dealer connecting agent_id={}", self.config.agent_id);
        Ok((dealer, monitor))
    }

    fn attach_monitor(&self, dealer: &zmq::Socket) -> zmq::Result<zmq::Socket> {
        let events = zmq::SocketEvent::HANDSHAKE_SUCCEEDED as i32 | zmq::SocketEvent::DISCONNECTED as i32;
        dealer.monitor(MONITOR_ENDPOINT, events)?;
        let monitor = self.ctx.socket(zmq::PAIR)?;
        monitor.set_linger(0)?;
        monitor.connect(MONITOR_ENDPOINT)?;
        Ok(monitor)
    }

    /// Starts one worker. A worker that panics fails the agent rather than
    /// leaving it half alive.
    fn spawn(&mut self, name: &str, work: impl FnOnce() + Send + 'static) -> anyhow::Result<()> {
        let shared = Arc::clone(&self.shared);
        let thread_name = name.to_string();
        let handle = thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                if let Err(payload) = panic::catch_unwind(AssertUnwindSafe(work)) {
                    shared.fail(format!(
                        "The {thread_name} thread panicked: {}",
                        panic_message(payload.as_ref())
                    ));
                }
            })
            .with_context(|| format!("Cannot start the {name} thread"))?;
        self.threads.push(handle);
        Ok(())
    }
}

/// The text a panic was raised with, when it was raised with text.
fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message")
}

impl Drop for Agent {
    fn drop(&mut self) {
        // The threads follow the shared stop source, so request the stop
        // before joining them.
        self.stop();
        for handle in self.threads.drain(..) {
            // The worker wrapper catches panics, so a failed join is unexpected.
            if handle.join().is_err() {
                log::error!("A worker thread could not be joined");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unstarted_agent() -> Agent {
        Agent::new(AgentConfig::default(), AgentTimings::default(), StopSource::new()).expect("default config is valid")
    }

    #[test]
    fn given_a_new_agent_when_nothing_failed_then_it_reports_no_failure() {
        // GIVEN an agent that was stopped normally
        let agent = unstarted_agent();
        agent.stop();
        // THEN a stop is not a failure
        assert!(agent.stop_requested());
        assert_eq!(agent.failure(), None);
    }

    #[test]
    fn given_an_agent_when_a_worker_fails_then_the_agent_stops_and_reports_the_first_failure() {
        // GIVEN an agent
        let agent = unstarted_agent();
        // WHEN two workers fail one after the other
        agent.shared.fail("first".to_string());
        agent.shared.fail("second".to_string());
        // THEN the agent stops and keeps the first reason
        assert!(agent.stop_requested());
        assert_eq!(agent.failure().as_deref(), Some("first"));
    }

    #[test]
    fn given_an_agent_when_a_worker_thread_panics_then_the_agent_stops_and_reports_the_panic() {
        // GIVEN an agent with a worker that panics
        let mut agent = unstarted_agent();
        agent
            .spawn("thewatcher-test", || panic!("collector exploded"))
            .expect("the thread starts");
        // WHEN the worker has finished
        let handle = agent.threads.pop().expect("one worker");
        handle.join().expect("the wrapper catches the panic");
        // THEN the agent is stopping and the failure names the thread and the panic
        assert!(agent.stop_requested());
        let failure = agent.failure().expect("a panic is a failure");
        assert!(failure.contains("thewatcher-test"), "{failure}");
        assert!(failure.contains("collector exploded"), "{failure}");
    }
}
