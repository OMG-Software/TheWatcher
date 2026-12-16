//! The server: the ROUTER data plane, the enrollment socket, the REST API, the
//! ZAP handler and storage, run as one loop (port of `server/server.hpp` and
//! `server/server.cpp`; the pieces that were separate headers live in
//! [`router_send`] and [`startup_signal`]).
//!
//! [`Server::run`] owns the sockets and the one thread that touches them. The
//! per-frame work is in [`data_plane`] (ROUTER frames, learned routes, command
//! dispatch) and [`enrollment`] (the unauthenticated REP socket); this file
//! holds construction, the poll loop and the once-a-second maintenance tick.
//!
//! Where Rust differs from the C++: there are no exceptions, so every handler
//! returns a `Result` and the loop logs an error instead of catching it
//! (SEC-01 still holds: nothing a handler returns ends the loop); `run` takes
//! `&self` and the state only the loop touches sits behind one mutex that the
//! loop holds for the whole run, so a `Server` can be shared as
//! `Arc<Server>` and stopped from another thread.

mod data_plane;
mod enrollment;
pub mod router_send;
pub mod startup_signal;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use thewatcher::crypto::z85_decode;
use thewatcher::text_safety::sanitize_log_text;
use thewatcher_host::zmq_settings::{
    DATA_PLANE_MAX_MESSAGE_BYTES, ENROLL_MAX_MESSAGE_BYTES, ENROLL_RECEIVE_HWM, ENROLL_SEND_TIMEOUT_MS,
    HANDSHAKE_IVL_MS, apply_connection_liveness, retry_on_eintr,
};

use crate::alert_pipeline::AlertPipeline;
use crate::api::{ApiServer, DEFAULT_LOGIN_IP_WINDOW_MS, DEFAULT_LOGIN_LOCKOUT_MS};
use crate::config::ServerConfig;
use crate::initial_password;
use crate::notification_worker::{NotificationKind, NotificationWorker};
use crate::offline_alerts::OfflineAlerts;
use crate::report_generator::{
    build_report_notification, load_report_last_sent_ms, load_report_schedule, report_due, report_retry_delay_ms,
};
use crate::retention::run_retention;
use crate::setting_parse::parse_int_setting;
use crate::status_engine::StatusEngine;
use crate::store::{Store, StoreResult, TenantRecord, make_store};
use crate::zap::ZapHandler;
use startup_signal::StartupSignal;

/// Binds the key of every approved agent in ZAP so agents reconnect after a
/// server restart without being approved again, and returns how many were
/// bound. SEC-04: each key is bound to its agent_id so ZAP can report the
/// authenticated identity of every CURVE peer. A suspended tenant's agents
/// stay out until it is resumed (ADR-0018).
pub fn bind_approved_agent_keys(store: &dyn Store, zap: &ZapHandler) -> StoreResult<usize> {
    let suspended: HashSet<i64> = store
        .list_tenants()?
        .into_iter()
        .filter(|tenant| tenant.suspended)
        .map(|tenant| tenant.tenant_id)
        .collect();
    let mut bound = 0;
    for agent in store.list_agents()? {
        if agent.approved && !agent.curve_public_key_z85.is_empty() && !suspended.contains(&agent.tenant_id) {
            zap.add_key(&agent.curve_public_key_z85, &agent.agent_id);
            log::debug!("Loaded approved agent key into ZAP id={}", agent.agent_id);
            bound += 1;
        }
    }
    Ok(bound)
}

/// Wall-clock milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    crate::api::now_ms()
}

/// How long one poll waits for traffic before the loop looks at the clock and
/// at the stop request.
const POLL_INTERVAL_MS: i64 = 100;

/// Issue #47: nothing one iteration of the loop fails with (a SQLite or
/// Postgres error, a socket error) may end the loop. The failure is logged and
/// retried after a growing pause. Only a run of this many failures in a row is
/// treated as fatal and returned from `run`, so the process exits non-zero and
/// the supervisor restarts it.
const FATAL_FAILURE_STREAK: u32 = 50;

/// How long a dispatched command waits for its ACK before it is forgotten (M-8).
const COMMAND_TTL_MS: i64 = 5 * 60 * 1000;

/// Retention (#76) runs at most once an hour.
const RETENTION_INTERVAL_MS: i64 = 3_600_000;

/// A command dispatched to a specific agent, awaiting its ACK.
/// SEC-04: `target_agent_id` lets the server verify that the ACK really
/// comes from the agent the command was sent to.
struct DispatchedCommand {
    /// The wire value of the command type (an unknown one is kept as sent).
    command_type: u8,
    dispatched_at_ms: i64,
    target_agent_id: String,
}

/// Issue #141: where an agent is reachable and when it last sent a frame there.
struct AgentRoute {
    routing_id: Vec<u8>,
    last_frame: Instant,
    /// The agent's tenant, whose `offline_after_seconds` the route expires by
    /// (ADR-0018).
    tenant_id: i64,
    /// The agent's heartbeat interval as last read from the store: on every
    /// frame (the frame handler reads the agent's record anyway) and on every
    /// route expiry. Expiry uses it as is when the store cannot be read.
    heartbeat_seconds: i32,
}

/// One tenant's scheduled digest delivery state (#49). The last-sent time
/// itself is persisted in the tenant's `reports.last_sent_ms` setting.
#[derive(Default)]
struct ReportState {
    in_flight: bool,
    failures: i32,
    next_attempt_ms: i64,
}

/// What only the loop thread touches. Declared apart from [`Server`] so one
/// mutex, held by the loop for the whole run, covers all of it.
struct LoopState {
    /// #43: one engine for the life of the server, so its per-agent stale and
    /// baseline caches survive between frames.
    status_engine: StatusEngine,
    offline_alerts: OfflineAlerts,
    /// command_id -> dispatched command; evicted on matching ACK or TTL expiry.
    dispatched_commands: HashMap<String, DispatchedCommand>,
    /// Issue #141: agent_id -> ROUTER routing id of the connection that last
    /// sent an authenticated, approved frame for that agent, and when. Commands
    /// go only to this learned route, never to a routing id equal to the
    /// agent_id: the peer chooses its own routing id, so another agent could
    /// claim it. `route_owners` is the reverse index (routing id -> agent_id).
    agent_routes: HashMap<String, AgentRoute>,
    route_owners: HashMap<Vec<u8>, String>,
    /// agent_id -> last enrollment request time (ms); used for rate limiting.
    enrollment_last_request_ms: HashMap<String, i64>,
    /// SEC-05: peer address -> last enrollment request time (ms); a second,
    /// milder rate limit keyed by connection source instead of the
    /// attacker-chosen agent_id.
    enrollment_peer_last_request_ms: HashMap<String, i64>,
    last_retention_run_ms: i64,
    /// tenant_id -> its digest delivery state (ADR-0018).
    reports: HashMap<i64, ReportState>,
}

/// The endpoints the sockets actually bound.
struct Endpoints {
    router: String,
    enrollment: String,
}

/// Orchestrates the ROUTER (metric/command data plane), enrollment REP socket,
/// REST API, ZAP auth handler, and storage backend.
pub struct Server {
    config: ServerConfig,
    ctx: zmq::Context,
    /// Outbound webhooks and report digests run on this worker's own thread so
    /// a slow endpoint cannot stall the data plane (#48).
    notifier: Arc<NotificationWorker>,
    store: Arc<dyn Store>,
    zap: Arc<ZapHandler>,
    api: ApiServer,
    /// The one path every alert takes (#52).
    alerts: Arc<AlertPipeline>,
    /// Copy of the agents that have a learned route, for the API threads (the
    /// routes themselves belong to the loop thread).
    reachable_agents: Arc<Mutex<HashSet<String>>>,
    /// Written by `run` before it signals startup.
    endpoints: OnceLock<Endpoints>,
    /// Set by `stop` and never cleared, so a stop that arrives before or
    /// during startup is not lost.
    stop_requested: AtomicBool,
    state: Mutex<LoopState>,
}

/// Writes a NOTICE entry: the `log` crate has no level between info and warning.
fn notice(message: &str) {
    thewatcher::logging::install().write(thewatcher::log_settings::LogLevel::Notice, "server", message);
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Server {
    /// Opens the store named by `config.db_type` ("postgres" or sqlite),
    /// creates the ZAP handler and API server, and preloads the keys of
    /// approved agents into ZAP, bound to their agent ids (SEC-04). Store
    /// errors are returned.
    ///
    /// `initial_password_file` is where the built-in admin's first password is
    /// kept, beside the config (ADR-0016). A new database's admin gets the
    /// password in it, written there first when there is none. The file is
    /// then checked against the account, and deleted once it holds no
    /// password anyone can use.
    pub fn new(config: ServerConfig, initial_password_file: &Path) -> anyhow::Result<Self> {
        log::debug!(
            "Creating server bind={} enrollment={} api={}:{} db_type={} db_path={} offline_after_seconds={}",
            config.bind_address,
            config.enrollment_address,
            config.api_host,
            config.api_port,
            config.db_type,
            config.db_path,
            config.offline_after_seconds
        );
        let store = make_store(&config.db_type, config.database_target(), &|| {
            initial_password::read_or_write_new(initial_password_file).map_err(anyhow::Error::from)
        })?;
        initial_password::reconcile(&*store, initial_password_file)
            .context("Cannot check the built-in admin's first password")?;
        // 2 IO threads.
        let ctx = zmq::Context::new();
        ctx.set_io_threads(2).context("Cannot configure the ZeroMQ context")?;
        let zap = Arc::new(ZapHandler::new(&ctx).context("Cannot start the ZAP handler")?);
        let api_port =
            u16::try_from(config.api_port).with_context(|| format!("Invalid API port {}", config.api_port))?;
        let api = ApiServer::new(
            Arc::clone(&store),
            Arc::clone(&zap),
            &config.api_host,
            api_port,
            DEFAULT_LOGIN_LOCKOUT_MS,
            DEFAULT_LOGIN_IP_WINDOW_MS,
        )?;
        // SEC-12: login throttling honours X-Forwarded-For / X-Real-IP only from these peers.
        api.set_trusted_proxies(&config.trusted_proxies);
        api.set_initial_password_file(initial_password_file.to_path_buf());
        // #54: the API refuses commands for an agent with no live route, not
        // just one stored as disconnected (the stored flag survives a restart).
        let reachable_agents = Arc::new(Mutex::new(HashSet::new()));
        {
            let reachable = Arc::clone(&reachable_agents);
            api.set_connectivity_check(move |agent_id| locked(&reachable).contains(agent_id));
        }
        let notifier = Arc::new(NotificationWorker::new().context("Cannot start the notification worker thread")?);
        let alerts = Arc::new(AlertPipeline::with_worker(Arc::clone(&store), Arc::clone(&notifier)));
        let offline_alerts = OfflineAlerts::new(Arc::clone(&store), Arc::clone(&alerts), config.offline_after_seconds)
            .context("Cannot read the operator-disconnected agents")?;
        // #43: built once the pipeline exists; the engine routes its alerts through it.
        let status_engine = StatusEngine::with_pipeline(Arc::clone(&store), Arc::clone(&alerts));

        let bound = bind_approved_agent_keys(&*store, &zap)?;
        log::debug!("Loaded {bound} approved agent keys into ZAP");

        Ok(Self {
            config,
            ctx,
            notifier,
            store,
            zap,
            api,
            alerts,
            reachable_agents,
            endpoints: OnceLock::new(),
            stop_requested: AtomicBool::new(false),
            state: Mutex::new(LoopState {
                status_engine,
                offline_alerts,
                dispatched_commands: HashMap::new(),
                agent_routes: HashMap::new(),
                route_owners: HashMap::new(),
                enrollment_last_request_ms: HashMap::new(),
                enrollment_peer_last_request_ms: HashMap::new(),
                last_retention_run_ms: 0,
                reports: HashMap::new(),
            }),
        })
    }

    /// The endpoint the ROUTER actually bound, e.g. "tcp://127.0.0.1:41873"
    /// when the config said "tcp://127.0.0.1:*". Valid once `run` has called
    /// `startup.succeed()`: it is written before that call, so waiting on the
    /// `StartupSignal` gives the happens-before. Empty before then.
    pub fn router_endpoint(&self) -> &str {
        self.endpoints.get().map_or("", |endpoints| endpoints.router.as_str())
    }

    /// The endpoint the enrollment socket actually bound; see
    /// [`router_endpoint`](Self::router_endpoint).
    pub fn enrollment_endpoint(&self) -> &str {
        self.endpoints
            .get()
            .map_or("", |endpoints| endpoints.enrollment.as_str())
    }

    /// The port the REST API listens on (the OS-assigned one when the config
    /// said 0). Valid on the same terms as the endpoints; 0 before then.
    pub fn api_port(&self) -> u16 {
        self.api.port()
    }

    /// The REST API's state, for code that embeds the server (tests take its
    /// change lock through it).
    pub fn api(&self) -> &crate::api::Api {
        self.api.api()
    }

    /// Thread-safe: true when `agent_id` has a learned route. Used by API threads.
    pub fn has_route(&self, agent_id: &str) -> bool {
        locked(&self.reachable_agents).contains(agent_id)
    }

    /// Asks `run` to return. Never cleared, so a stop that arrives before or
    /// during startup is not lost.
    pub fn stop(&self) {
        log::trace!("Stop requested");
        self.stop_requested.store(true, Ordering::SeqCst);
    }

    /// Blocks until `stop` is called or a fatal error occurs. Binds the ROUTER
    /// (CURVE when a server key is set) and enrollment REP sockets, starts the
    /// API, then polls them. SEC-01: a handler error is logged and never ends
    /// the loop. SEC-02: message size and handshake time are bounded. Calls
    /// `startup.succeed()` once ready; a failure before that (a socket bind
    /// failure, say) is returned and also reported with `startup.fail()`.
    pub fn run(&self, startup: Option<&StartupSignal>) -> anyhow::Result<()> {
        let mut state = locked(&self.state);
        let result = self.run_loop(&mut state, startup);
        if let (Err(error), Some(startup)) = (&result, startup) {
            startup.fail(error);
        }
        // Stopping twice, or without a start, is harmless.
        self.api.stop();
        if result.is_ok() {
            log::info!("Stopped.");
        }
        result
    }

    fn router_socket(&self) -> anyhow::Result<zmq::Socket> {
        let router = self.ctx.socket(zmq::ROUTER)?;
        router.set_linger(0)?;
        // Sending to an identity with no live connection fails with EHOSTUNREACH
        // instead of silently dropping the frame, so dispatch_commands can tell
        // that a command was not delivered (#54).
        router.set_router_mandatory(true)?;
        // SEC-02: reject oversize messages at the socket layer and bound the
        // connection handshake so hostile peers cannot exhaust server memory.
        router.set_maxmsgsize(DATA_PLANE_MAX_MESSAGE_BYTES)?;
        router.set_handshake_ivl(HANDSHAKE_IVL_MS)?;
        // #143: heartbeats and TCP keepalive drop peers that vanished without
        // closing, and handover lets a reconnecting agent replace a connection
        // that still holds its routing id. Handover is safe because the routing
        // id is only an address: identity comes from ZAP (#141, SEC-04), commands
        // go to the route learned from authenticated frames, and every frame is
        // checked against the session key (#144).
        apply_connection_liveness(&router)?;
        router.set_router_handover(true)?;

        if self.config.server_public_key.is_empty() {
            log::warn!("Server public key is empty; ROUTER socket CURVE encryption is disabled");
        } else {
            log::debug!("Configuring ROUTER socket as CURVE server");
            let secret = z85_decode(&self.config.server_secret_key)
                .map_err(|error| anyhow::anyhow!("Invalid server secret key: {error}"))?;
            router.set_curve_server(true)?;
            router.set_curve_secretkey(&secret)?;
        }
        Ok(router)
    }

    fn bound_endpoint(socket: &zmq::Socket) -> anyhow::Result<String> {
        socket
            .get_last_endpoint()?
            .map_err(|raw| anyhow::anyhow!("The bound endpoint is not text: {raw:?}"))
    }

    fn run_loop(&self, state: &mut LoopState, startup: Option<&StartupSignal>) -> anyhow::Result<()> {
        // ROUTER: encrypted data plane for metric/heartbeat/ack traffic
        let router = self.router_socket()?;
        router.bind(&self.config.bind_address)?;
        let router_endpoint = Self::bound_endpoint(&router)?;
        log::info!("ROUTER bound to {router_endpoint}");

        let enroll = enrollment_socket(&self.ctx)?;
        enroll.bind(&self.config.enrollment_address)?;
        let enrollment_endpoint = Self::bound_endpoint(&enroll)?;
        log::info!("Enrollment REP bound to {enrollment_endpoint}");

        self.api.start()?;
        log::info!("REST API on {}:{}", self.config.api_host, self.api.port());

        // The endpoints are written before startup is signalled, so a waiter
        // on the signal sees them. A second run keeps the first's values.
        let _ = self.endpoints.set(Endpoints {
            router: router_endpoint,
            enrollment: enrollment_endpoint,
        });
        // A stop() that arrived while the sockets were binding stays in effect:
        // stop_requested is only ever set by stop(), never cleared here.
        if let Some(startup) = startup {
            startup.succeed();
        }
        let mut next_offline_scan = Instant::now();
        let mut failure_streak: u32 = 0;
        while !self.stop_requested.load(Ordering::SeqCst) {
            match self.iterate(state, &router, &enroll, &mut next_offline_scan) {
                Ok(()) => failure_streak = 0,
                Err(error) => {
                    failure_streak += 1;
                    log::error!("Server loop error ({failure_streak} in a row): {error}");
                    if failure_streak >= FATAL_FAILURE_STREAK {
                        return Err(error);
                    }
                    // Back off up to 5 s, in short slices so stop() stays responsive.
                    let pause = Duration::from_millis(u64::from((failure_streak * 100).min(5000)));
                    let slice = Duration::from_millis(50);
                    let mut waited = Duration::ZERO;
                    while waited < pause && !self.stop_requested.load(Ordering::SeqCst) {
                        std::thread::sleep(slice);
                        waited += slice;
                    }
                }
            }
        }
        Ok(())
    }

    /// One turn of the loop: poll, handle what arrived, dispatch commands and,
    /// once a second, run the tick.
    fn iterate(
        &self,
        state: &mut LoopState,
        router: &zmq::Socket,
        enroll: &zmq::Socket,
        next_offline_scan: &mut Instant,
    ) -> anyhow::Result<()> {
        let mut items = [router.as_poll_item(zmq::POLLIN), enroll.as_poll_item(zmq::POLLIN)];
        // EINTR from a signal is a retry, not an error (issue #84).
        retry_on_eintr(|| zmq::poll(&mut items, POLL_INTERVAL_MS))?;
        let router_ready = items[0].is_readable();
        let enroll_ready = items[1].is_readable();

        if router_ready {
            // SEC-01: no handler error may end the loop: the ROUTER has no
            // reply state, so logging and continuing is always safe.
            if let Err(error) = self.handle_router_frame(state, router) {
                log::error!("ROUTER handler error: {error}");
            }
        }
        if enroll_ready {
            // handle_enrollment guarantees a reply on every path; this is a
            // last-resort backstop for failures before its internal handling.
            if let Err(error) = self.handle_enrollment(state, enroll) {
                log::error!("Enrollment handler error: {error}");
            }
        }

        self.dispatch_commands(state, router);
        if Instant::now() >= *next_offline_scan {
            // Advance first so a failing check is retried once a second
            // instead of on every poll.
            *next_offline_scan = Instant::now() + Duration::from_secs(1);
            self.tick(state, router, now_ms())?;
        }
        Ok(())
    }

    /// The once-a-second work: offline scan and route expiry, escalation,
    /// maintenance, command eviction and the scheduled report.
    fn tick(&self, state: &mut LoopState, router: &zmq::Socket, now: i64) -> anyhow::Result<()> {
        // The whole scan, from reading the agents to raising their alerts, is
        // one step for a suspension or resume (Api::suspension_gate): it never
        // reads an agent from before a resume restarted its timeout with the
        // tenant's flag from after it, and never alerts on an agent whose
        // tenant was suspended after it was read. The scan waits for no lock
        // of the API, and queues the alerts' webhooks rather than sending them.
        let scanned = {
            let _suspension_gate = self.api.api().suspension_gate();
            Self::scan_offline_agents(state, now)
        };
        // Routes expire whether or not offline detection is on, and whether
        // or not the scan worked: the API refuses commands for an agent with
        // no route, and a silent agent's route is dead whether or not its
        // silence raises an alert. A scan error is still returned (after the
        // expiry), so the loop logs and counts it.
        let expired = self.expire_routes(state, router);
        scanned?;
        expired?;

        let tenants = self.store.list_tenants()?;
        self.escalate_alerts(&tenants, now)?;

        self.run_periodic_maintenance(state, now);

        // Evict dispatched commands that never received an ACK (M-8).
        state.dispatched_commands.retain(|command_id, command| {
            let stale = now - command.dispatched_at_ms > COMMAND_TTL_MS;
            if stale {
                log::debug!("Evicting stale dispatched command id={command_id}");
            }
            !stale
        });

        // A bad report setting or a failing webhook must not stop the loop.
        if let Err(error) = self.maybe_send_reports(state, &tenants, now) {
            log::error!("Scheduled report failed: {error}");
        }
        Ok(())
    }

    /// Escalates each tenant's unacknowledged alerts older than its own
    /// escalation timeout (ADR-0018): its saved `escalation_timeout_seconds`,
    /// else an hour. A suspended tenant's alerts are left as they are.
    fn escalate_alerts(&self, tenants: &[TenantRecord], now: i64) -> StoreResult<()> {
        let saved: HashMap<i64, String> = self
            .store
            .list_tenant_setting("escalation_timeout_seconds")?
            .into_iter()
            .collect();
        for tenant in tenants.iter().filter(|tenant| !tenant.suspended) {
            let escalation_seconds = saved
                .get(&tenant.tenant_id)
                .map_or(3600, |text| parse_int_setting(text, 3600, "escalation_timeout_seconds"));
            if escalation_seconds > 0 {
                let cutoff = now - i64::from(escalation_seconds) * 1000;
                self.store.escalate_old_alerts(tenant.tenant_id, cutoff, now)?;
            }
        }
        Ok(())
    }

    /// #46: marks agents silent past their per-agent cutoff (their tenant's
    /// setting, heartbeat interval) offline and raises their alerts, in the
    /// tenants that have offline detection on.
    fn scan_offline_agents(state: &mut LoopState, now: i64) -> StoreResult<()> {
        state.offline_alerts.raise_for_offline_agents(now)?;
        Ok(())
    }

    /// Runs the traffic-independent periodic jobs, about once a second from
    /// the loop whether or not any agent is sending data. It ends timed and
    /// scheduled maintenance (#44, #45) and, at most once an hour, prunes data
    /// past its retention period (#76). It also purges expired sessions, so an
    /// idle server still does. Other periodic jobs that must not depend on
    /// traffic belong here. Errors are logged so a failing job cannot stop the
    /// server loop.
    fn run_periodic_maintenance(&self, state: &mut LoopState, now: i64) {
        // Timed manual maintenance and scheduled windows share one state machine.
        match state.status_engine.reconcile_maintenance(now) {
            // The agent may have been paused while in maintenance (starting
            // it from the API sends PAUSE), so its end sends RESUME.
            Ok(pass) => {
                for (agent_id, error) in &pass.failed {
                    log::error!(
                        "Maintenance reconcile failed agent_id={}: {error}",
                        sanitize_log_text(agent_id)
                    );
                }
                for agent_id in pass.ended {
                    if let Err(error) = self.api.api().owe_resume_from_loop(&agent_id) {
                        log::error!(
                            "Cannot send RESUME after maintenance ended agent_id={}: {error}",
                            sanitize_log_text(&agent_id)
                        );
                    }
                }
            }
            Err(error) => log::error!("Maintenance reconcile failed: {error}"),
        }

        // Expired sessions are also purged from requests; doing it here too
        // means an idle server (no logins, no dashboard) does not keep them. The
        // API object spaces the purges five minutes apart and retries after a
        // failure.
        self.api.purge_expired_sessions_if_due(now);

        if now - state.last_retention_run_ms >= RETENTION_INTERVAL_MS {
            // Set first: a failing prune is retried next hour, not every second.
            state.last_retention_run_ms = now;
            if let Err(error) = run_retention(self.store.as_ref(), now) {
                log::error!("Retention run failed: {error}");
            }
        }
    }

    /// Sends each tenant's scheduled digest when one is due (#48, #49,
    /// ADR-0018). Building a payload is quick and happens here; the HTTP POST
    /// runs on the notification worker. A tenant's last-sent time lives in its
    /// `reports.last_sent_ms` setting, so a restart inside the scheduled hour
    /// does not send it again. A failed delivery (no response or a non-2xx
    /// status) is retried with backoff while the scheduled hour lasts. A
    /// suspended tenant gets no digest.
    fn maybe_send_reports(&self, state: &mut LoopState, tenants: &[TenantRecord], now: i64) -> anyhow::Result<()> {
        // Record the outcome of digests the worker finished since the last tick.
        for result in self.notifier.drain_results() {
            if result.kind != NotificationKind::ReportDigest {
                continue;
            }
            let report = state.reports.entry(result.tenant_id).or_default();
            report.in_flight = false;
            if result.success {
                report.failures = 0;
                // Logged, not returned: the drained results of the other
                // tenants must still clear their in-flight flags, or their
                // digests stop until a restart.
                if let Err(error) = self
                    .store
                    .set_tenant_settings(result.tenant_id, &[("reports.last_sent_ms", &now.to_string())])
                {
                    // Without the record the digest looks due again; wait
                    // before sending it once more rather than every tick.
                    report.next_attempt_ms = now + report_retry_delay_ms(1);
                    log::error!(
                        "Reports: cannot record the digest of tenant {} as sent: {error}",
                        result.tenant_id
                    );
                }
                log::info!(
                    "Reports: digest delivered tenant={} status={}",
                    result.tenant_id,
                    result.http_status
                );
            } else {
                report.failures += 1;
                let delay = report_retry_delay_ms(report.failures);
                report.next_attempt_ms = now + delay;
                log::warn!(
                    "Reports: digest delivery failed tenant={} status={}, retry in {} s",
                    result.tenant_id,
                    result.http_status,
                    delay / 1000
                );
            }
        }

        let enabled: HashSet<i64> = self
            .store
            .list_tenant_setting("reports.enabled")?
            .into_iter()
            .filter(|(_, value)| value == "true")
            .map(|(tenant_id, _)| tenant_id)
            .collect();
        // A deleted tenant's state goes with it.
        state
            .reports
            .retain(|tenant_id, report| report.in_flight || tenants.iter().any(|t| t.tenant_id == *tenant_id));
        let mut failure = None;
        for tenant in tenants {
            if tenant.suspended || !enabled.contains(&tenant.tenant_id) {
                continue;
            }
            // One tenant's bad setting must not hold back the others' digests.
            if let Err(error) = self.maybe_send_report(state, tenant.tenant_id, now) {
                log::error!("Scheduled report of tenant {} failed: {error}", tenant.tenant_id);
                failure = Some(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Sends the tenant's digest when it is due and none is in flight.
    fn maybe_send_report(&self, state: &mut LoopState, tenant_id: i64, now: i64) -> anyhow::Result<()> {
        let report = state.reports.entry(tenant_id).or_default();
        if report.in_flight || now < report.next_attempt_ms {
            return Ok(());
        }
        let schedule = load_report_schedule(self.store.as_ref(), tenant_id)?;
        let last_sent_ms = load_report_last_sent_ms(self.store.as_ref(), tenant_id)?;
        if !report_due(&schedule, last_sent_ms, now) {
            report.failures = 0; // outside the slot: start the next one fresh
            return Ok(());
        }

        let Some(notification) = build_report_notification(self.store.as_ref(), tenant_id, now)? else {
            // No usable URL: check again in a minute rather than every second.
            report.next_attempt_ms = now + report_retry_delay_ms(1);
            return Ok(());
        };
        log::info!("Sending the scheduled fleet digest report of tenant {tenant_id}");
        if self.notifier.submit(notification) {
            report.in_flight = true;
        } else {
            report.next_attempt_ms = now + report_retry_delay_ms(1);
        }
        Ok(())
    }
}

/// The enrollment socket: REP, plain text (no CURVE), reachable by anyone.
fn enrollment_socket(ctx: &zmq::Context) -> anyhow::Result<zmq::Socket> {
    let enroll = ctx.socket(zmq::REP)?;
    enroll.set_linger(0)?;
    // SEC-02: enrollment frames are tiny; 64 KiB is a generous ceiling, and
    // each peer may queue only a few. The handshake and send timeouts keep
    // unauthenticated peers from stalling the single data-plane thread.
    enroll.set_maxmsgsize(ENROLL_MAX_MESSAGE_BYTES)?;
    enroll.set_rcvhwm(ENROLL_RECEIVE_HWM)?;
    enroll.set_handshake_ivl(HANDSHAKE_IVL_MS)?;
    enroll.set_sndtimeo(ENROLL_SEND_TIMEOUT_MS)?;
    Ok(enroll)
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use thewatcher_host::zmq_settings::{ENROLL_MAX_MESSAGE_BYTES, ENROLL_RECEIVE_HWM};

    use super::enrollment_socket;

    #[test]
    fn given_the_enrollment_socket_when_it_is_made_then_it_queues_few_messages_per_peer() {
        // GIVEN a ZeroMQ context
        let ctx = zmq::Context::new();

        // WHEN the unauthenticated enrollment socket is made
        let socket = enrollment_socket(&ctx).expect("an enrollment socket");

        // THEN each peer may queue only a few messages, not libzmq's default
        // 1000 of up to 64 KiB each, and each message stays within its limit
        let receive_hwm = socket.get_rcvhwm().unwrap();
        assert_eq!(receive_hwm, ENROLL_RECEIVE_HWM);
        assert!(receive_hwm <= 4, "{receive_hwm} messages may queue per peer");
        assert_eq!(socket.get_maxmsgsize().unwrap(), ENROLL_MAX_MESSAGE_BYTES);
    }
}
