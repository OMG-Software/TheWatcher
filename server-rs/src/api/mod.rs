//! The REST API (port of `server/api.hpp` and `server/api.cpp`).
//!
//! `ApiServer` owns a tokio runtime that runs hyper's HTTP/1 server (the C++
//! used cpp-httplib's thread pool). Handlers are synchronous because the store
//! blocks: every request runs on a blocking-pool thread. Commands posted to the
//! API are placed in a thread-safe queue; the ZeroMQ server thread drains that
//! queue and forwards them to agents.
//!
//! TLS note (I-4): this server speaks plain HTTP. All API traffic, including
//! session cookies and login credentials, is sent unencrypted unless a
//! TLS-terminating reverse proxy (e.g. nginx, Caddy) sits in front of it. For
//! production deployments, place the API behind such a proxy and set the
//! `THEWATCHER_API_HOST` binding to 127.0.0.1 so the plain-HTTP port is not
//! exposed directly on the network.
//!
//! # Adding a route group
//!
//! 1. Create `api/<group>.rs` with `pub(super) fn register(routes: &mut Routes)`
//!    and one function per route,
//!    `fn name(api: &Api, req: &Request, res: &mut Response) -> HandlerResult`.
//!    Register with `routes.get("/api/x/:id", name)` (also `post`, `put`,
//!    `delete`); read `:id` with `req.path_id()` (400 unless a positive
//!    integer) or `req.path_param("id")`.
//! 2. Add `mod <group>;` below and one line `<group>::register(&mut routes);`
//!    in [`build_routes`].
//! 3. In a handler: `let session = api.require_level(req, Level::Viewer)?;` (or
//!    `Level::Operator`, `Level::Admin`; 401/403 are returned by `?`) or
//!    `api.require_agent_access(req, Level::Operator, &agent_id)?` (403 for
//!    another tenant's agent, 404 for an unknown one). Every record a handler
//!    reads or changes must belong to `session.tenant_id`. Parse the body with
//!    `parse_json_body(req)?` (415/400) and read fields with
//!    `crate::json::get_at/value`; `?` turns `ValidationError`, `JsonError`
//!    and `StoreError` into the C++ responses. Return `Err(ApiError::new(404,
//!    "..."))` (or `not_found`, `forbidden`, `conflict`, `bad_request`) for an
//!    `{"error": ...}` answer, or fill `res` with `res.set_json(&value)` and
//!    return `Ok(())`. Rendering helpers are in [`render`], input helpers in
//!    [`helpers`] (`json_integer`, `query_limit`, `check_*`), the shared
//!    agent-config validation in [`agent_config`].
//! 4. Commands: call `api.admit_command(&agent_id)?` first (409 when the agent
//!    cannot receive commands), then `api.enqueue_simple_command(&id,
//!    CommandType::X)` or `api.enqueue_command(&id, cmd)`.
//! 5. Audit with `api.audit("event", "outcome", &user, &api.client_ip(req),
//!    "target")`. A handler that audits its own 403 calls `res.mark_audited()`.

mod agent_commands;
pub mod agent_config;
mod agent_configure;
mod agent_history;
mod agents;
mod alerts;
mod audit;
mod auth;
mod commands;
mod enrollment_token;
mod error;
mod groups;
pub mod helpers;
mod login;
mod maintenance;
mod metrics;
mod origin;
mod proxy;
mod purge;
pub mod render;
mod request;
mod response;
mod router;
mod runbooks;
mod server;
mod settings;
mod silences;
mod tenants;
mod throttle;
mod users;
mod views;
mod write_timeout;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError};
use std::time::Duration;

use crate::sodium;
use crate::store::Store;
use crate::zap::ZapHandler;

pub use audit::{audit_line, sanitize_audit_text};
pub use auth::{can_modify_view, check_refusal, view_visible_to_session};
pub use commands::{ConnectivityCheck, PendingCommand};
pub use error::{ApiError, HandlerResult};
pub use helpers::{now_ms, parse_json_body, parse_optional_json_body};
pub use proxy::{ProxyRange, UNKNOWN_CLIENT};
pub use request::Request;
pub use response::Response;
pub use router::{Handler, Routes};
pub use throttle::{LoginReservation, ThrottleDenial};

/// Default length of the per-(address, user) and per-user failure windows: 15 minutes.
pub const DEFAULT_LOGIN_LOCKOUT_MS: i64 = 15 * 60 * 1000;
/// Default length of the per-address failure window: one minute.
pub const DEFAULT_LOGIN_IP_WINDOW_MS: i64 = 60 * 1000;

/// A clock in milliseconds, for the test seams.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;
/// Runs with the user name right after a login attempt's slot is counted.
pub type AfterReservationHook = Arc<dyn Fn(&str) + Send + Sync>;
/// Runs with the user id after a self-service password change verified the
/// current password and before the store applies the change.
pub type PasswordChangeHook = Arc<dyn Fn(i64) + Send + Sync>;
/// Runs with the route's name and the id it changes, inside the change lock,
/// between a route's checks and its write (see [`Api::change_lock`]).
pub type ChangeWindowHook = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// Locks a mutex, ignoring poison: a panic elsewhere must not take the API down.
pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Failure counters of the login throttle, and the trusted proxies (both are
/// read under the one lock the C++ `login_mutex_` was).
#[derive(Default)]
pub(crate) struct LoginState {
    /// (client_ip|username) -> (fail_count, window_start_ms)
    failures: HashMap<String, (i32, i64)>,
    /// Account-wide, keyed by username alone (high threshold).
    account_failures: HashMap<String, (i32, i64)>,
    /// SEC-12: per-source-IP failure throttle.
    ip_failures: HashMap<String, (i32, i64)>,
    trusted_proxies: Vec<ProxyRange>,
}

/// What a handler works with: the store, the ZAP handler and the API's shared
/// state (sessions, throttle, command queue). One per [`ApiServer`].
pub struct Api {
    store: Arc<dyn Store>,
    zap: Arc<ZapHandler>,
    connectivity_check: RwLock<Option<ConnectivityCheck>>,
    cmd_queue: Mutex<std::collections::VecDeque<PendingCommand>>,
    /// Agents owed a RESUME (see [`Api::owe_resume`]).
    /// Agents owed a RESUME, each with the ids of the RESUME commands queued
    /// for this debt: only an ACK of one of them settles it.
    owed_resumes: Mutex<std::collections::HashMap<String, std::collections::HashSet<String>>>,
    /// See [`Api::change_lock`].
    change_mutex: Mutex<()>,
    /// See [`Api::suspension_gate`].
    suspension_rwlock: RwLock<()>,
    /// Threads waiting for the suspension gate (see [`Api::suspension_gate_waiters`]).
    suspension_waiters: AtomicUsize,
    /// Suspensions made since the server started, and the count at each
    /// tenant's latest (see [`Api::suspended_since`]).
    suspensions: AtomicU64,
    last_suspension: Mutex<HashMap<i64, u64>>,
    login: Mutex<LoginState>,
    login_lockout_ms: i64,
    login_ip_window_ms: i64,
    /// Argon2 hash of a throwaway password; verified when a login names an
    /// unknown or disabled user so those paths cost the same as a real one.
    dummy_password_hash: String,
    /// Purge-clock time at which the last successful purge finished, or
    /// `NEVER_PURGED` before the first one (so the first call always purges,
    /// whatever the monotonic clock's origin).
    last_session_purge_done_ms: AtomicI64,
    /// At most one purge in flight.
    session_purge_running: AtomicBool,
    started: std::time::Instant,
    login_clock: RwLock<Option<Clock>>,
    purge_clock: RwLock<Option<Clock>>,
    after_reservation_hook: RwLock<Option<AfterReservationHook>>,
    password_change_hook: RwLock<Option<PasswordChangeHook>>,
    change_window_hook: RwLock<Option<ChangeWindowHook>>,
    /// Where the built-in admin's first password is kept (ADR-0016), deleted
    /// once a sign-in replaces it. `None` when the server keeps no such file.
    initial_password_file: RwLock<Option<PathBuf>>,
}

/// The default security headers on every response.
const DEFAULT_HEADERS: [(&str, &str); 5] = [
    ("Cache-Control", "no-store"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
];

/// The response before a handler touches it: status 200 and the default headers.
pub(crate) fn response_with_default_headers() -> Response {
    let mut response = Response::default();
    for (name, value) in DEFAULT_HEADERS {
        response.set_header(name, value);
    }
    response
}

fn read_hook<T: Clone>(hook: &RwLock<Option<T>>) -> Option<T> {
    hook.read().unwrap_or_else(PoisonError::into_inner).clone()
}

fn write_hook<T>(hook: &RwLock<Option<T>>, value: Option<T>) {
    *hook.write().unwrap_or_else(PoisonError::into_inner) = value;
}

impl Api {
    /// The file the built-in admin's first password is kept in, if any.
    pub(crate) fn initial_password_file(&self) -> Option<PathBuf> {
        read_hook(&self.initial_password_file)
    }

    /// `login_lockout_ms` / `login_ip_window_ms` configure the login rate
    /// limiter windows; production uses the defaults, tests shrink them.
    pub fn new(
        store: Arc<dyn Store>,
        zap: Arc<ZapHandler>,
        login_lockout_ms: i64,
        login_ip_window_ms: i64,
    ) -> anyhow::Result<Self> {
        // Hash of random bytes generated now, with the same Argon2 parameters as
        // hash_password, so verifying against it costs what a real verification
        // costs (issue #154) and no secret-looking literal lives in the source.
        let dummy_password_hash = sodium::hash_password(&sodium::random_hex(32)?)?;
        Ok(Self {
            store,
            zap,
            connectivity_check: RwLock::new(None),
            cmd_queue: Mutex::new(std::collections::VecDeque::new()),
            owed_resumes: Mutex::new(std::collections::HashMap::new()),
            change_mutex: Mutex::new(()),
            suspension_rwlock: RwLock::new(()),
            suspension_waiters: AtomicUsize::new(0),
            suspensions: AtomicU64::new(0),
            last_suspension: Mutex::new(HashMap::new()),
            login: Mutex::new(LoginState::default()),
            login_lockout_ms,
            login_ip_window_ms,
            dummy_password_hash,
            last_session_purge_done_ms: AtomicI64::new(purge::NEVER_PURGED),
            session_purge_running: AtomicBool::new(false),
            started: std::time::Instant::now(),
            login_clock: RwLock::new(None),
            purge_clock: RwLock::new(None),
            after_reservation_hook: RwLock::new(None),
            password_change_hook: RwLock::new(None),
            change_window_hook: RwLock::new(None),
            initial_password_file: RwLock::new(None),
        })
    }

    pub fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    pub fn zap(&self) -> &ZapHandler {
        &self.zap
    }

    /// Held by every route that checks the caller's access, or reads what it
    /// changes, and then writes: the agent routes (the Configure save, the
    /// thresholds, interval, process limit, group, description and runbook
    /// routes, approval, rejection and deletion with their ZAP key binding),
    /// the command, pause, resume and maintenance routes, the alert, silence,
    /// maintenance window, runbook link, settings, group, view and user
    /// routes. Every change of access holds it too: a user's role or groups,
    /// creating, disabling, enabling or deleting a user, a password change
    /// (which ends the account's other sessions: all of them for an admin's
    /// reset, all but the one that made it for a self-service change), and an
    /// agent's groups or its deletion. These routes take it through
    /// [`Api::change_lock_authorized`], so the caller's access is checked under
    /// it as well; the exception is a self-service password change, whose
    /// store write itself applies only while the request's session is still
    /// live. A check made under it cannot be overtaken by another of these
    /// writes before its own write lands, so no save is lost to a stale read,
    /// nothing is written on access revoked in between, and no key ends up
    /// bound twice or removed from the agent that now owns it. A new write
    /// route that checks access takes it the same way.
    ///
    /// The server loop takes it to expire routes, without waiting (see
    /// [`Api::try_change_lock`]), so a command admitted under it is queued,
    /// and sent, before its agent's route can expire. Only store calls and
    /// in-memory updates (the ZAP key set, the command queue, the loop's
    /// routes and its non-blocking sends) run under it, never password
    /// hashing or anything that waits on a client or an agent.
    pub fn change_lock(&self) -> MutexGuard<'_, ()> {
        locked(&self.change_mutex)
    }

    /// The change lock if it is free now, else `None`: for the server loop,
    /// which must not wait for an API request.
    pub(crate) fn try_change_lock(&self) -> Option<MutexGuard<'_, ()>> {
        match self.change_mutex.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// The suspension gate, shared (ADR-0018): the data plane holds it from
    /// reading whether an agent's tenant is suspended to the last thing it
    /// does with that agent's frame or command (storing, alerting, answering,
    /// sending). A suspension or resume takes it exclusively, through
    /// [`Api::suspension_change`], while it stores the flag. A frame that read
    /// the tenant as active is therefore done with before the suspension is
    /// stored, and every later frame reads it suspended: nothing of the
    /// tenant is stored or sent once its suspension is.
    ///
    /// The server loop is its only shared holder, and it never waits for the
    /// change lock while holding it, so the suspension route, which holds the
    /// change lock, cannot deadlock with it.
    pub(crate) fn suspension_gate(&self) -> RwLockReadGuard<'_, ()> {
        match self.suspension_rwlock.try_read() {
            Ok(guard) => return guard,
            Err(TryLockError::Poisoned(poisoned)) => return poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {}
        }
        self.suspension_waiters.fetch_add(1, Ordering::SeqCst);
        let guard = self.suspension_rwlock.read().unwrap_or_else(PoisonError::into_inner);
        self.suspension_waiters.fetch_sub(1, Ordering::SeqCst);
        guard
    }

    /// How many threads are waiting for the suspension gate now: the server
    /// loop, while a suspension or resume holds it. Lets a test see that the
    /// loop has reached the gate with a frame or command in hand.
    pub fn suspension_gate_waiters(&self) -> usize {
        self.suspension_waiters.load(Ordering::SeqCst)
    }

    /// The suspension gate, exclusive: see [`Api::suspension_gate`].
    pub(crate) fn suspension_change(&self) -> RwLockWriteGuard<'_, ()> {
        self.suspension_rwlock.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the change lock, then authorizes the request again with
    /// `authorize` and returns the lock with what that returned. The route has
    /// already authorized the request once, so a client without access is
    /// turned away without waiting for the lock; this second check, on the
    /// role and groups as they are now, is the one the write relies on. A
    /// request that waited for the lock while its access was revoked is
    /// refused rather than written with the access it had before.
    ///
    /// The caller binds the guard to a name and keeps it until its write has
    /// landed: `let (_change_guard, session) = ...` holds the lock to the end
    /// of the scope, as every route does, while a bare `_` in that pattern
    /// would drop it at once and let a change of access in between.
    pub fn change_lock_authorized<T>(
        &self,
        authorize: impl FnOnce() -> Result<T, ApiError>,
    ) -> Result<(MutexGuard<'_, ()>, T), ApiError> {
        let guard = self.change_lock();
        let authorized = authorize()?;
        Ok((guard, authorized))
    }

    /// Test seam: runs on the request thread inside the change lock, after a
    /// route made its checks and before its write, with the route's name
    /// (`approve_agent`, `delete_agent`, `configure_agent`, `update_view`,
    /// `suspend_tenant`, `resume_tenant`) and the id it changes, so a test can
    /// send a competing request from inside that window. The tenant routes run
    /// it holding the suspension gate as well (see [`Api::suspension_gate`]).
    /// `None` in production.
    pub fn set_change_window_test_hook(&self, hook: Option<ChangeWindowHook>) {
        write_hook(&self.change_window_hook, hook);
    }

    /// The change window test seam: a no-op in production.
    pub(crate) fn change_window(&self, route: &str, id: &str) {
        if let Some(hook) = read_hook(&self.change_window_hook) {
            hook(route, id);
        }
    }

    /// The login throttle's clock: the test clock when one is installed.
    pub(crate) fn login_now(&self) -> i64 {
        match read_hook(&self.login_clock) {
            Some(clock) => clock(),
            None => now_ms(),
        }
    }

    pub(crate) fn after_reservation(&self, username: &str) {
        if let Some(hook) = read_hook(&self.after_reservation_hook) {
            hook(username);
        }
    }

    pub(crate) fn after_current_password_verified(&self, user_id: i64) {
        if let Some(hook) = read_hook(&self.password_change_hook) {
            hook(user_id);
        }
    }

    /// Runs one request through the routes: the default headers, the matched
    /// handler (an error becomes its response; a panic a generic 500), then
    /// the post-routing step (CORS headers, the `permission_denied` audit of
    /// every 403 no handler audited, issue #70).
    pub(crate) fn dispatch(&self, routes: &Routes, mut request: Request) -> Response {
        let mut response = response_with_default_headers();
        match routes.find(&request.method, &request.path) {
            router::Routed::Preflight => response.status = 204,
            router::Routed::NotFound => response.status = 404,
            router::Routed::Handler(handler, params) => {
                request.path_params = params;
                let outcome =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(self, &request, &mut response)));
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => error.write(&request, &mut response),
                    Err(_) => {
                        // Anything a handler does not catch becomes a generic JSON 500; the cause is logged.
                        log::warn!("Unhandled panic in {} {:?}", request.method, request.path);
                        response.set_error(500, "internal error");
                    }
                }
            }
        }
        self.post_routing(&request, &mut response);
        response
    }

    fn post_routing(&self, request: &Request, response: &mut Response) {
        origin::apply_browser_origin_headers(request, response);
        // Issue #70: every 403 is an authorization failure. Handling it here
        // covers all routes without touching each handler.
        if response.status == 403 && !response.is_audited() {
            // The audit line still records the denial with an unknown user when
            // the session cannot be read. The user is read without the tenant
            // header, which may be what was refused, and the tenant it named is
            // recorded when it is not the user's own (ADR-0018).
            let (user, own_tenant) = match self.signed_in_user(request) {
                Ok(Some(session)) => (session.login, Some(session.user_tenant_id)),
                _ => ("-".to_string(), None),
            };
            let named = auth::named_tenant(request).ok().flatten();
            let tenant = named.filter(|tenant_id| Some(*tenant_id) != own_tenant);
            audit::audit_in_tenant(
                "permission_denied",
                "denied",
                &user,
                &self.client_ip(request),
                &format!("{} {}", request.method, request.path),
                tenant,
            );
        }
    }

    /// Writes an AUDIT line (NOTICE) for an authentication or authorization
    /// event. user/target are sanitised; detail must not contain secrets.
    pub fn audit(&self, event: &str, outcome: &str, user: &str, source: &str, target: &str) {
        audit::audit(event, outcome, user, source, target);
    }

    /// The client address used for login throttling (see [`proxy::client_ip`]).
    pub fn client_ip(&self, request: &Request) -> String {
        let proxies = locked(&self.login).trusted_proxies.clone();
        proxy::client_ip(request, &proxies)
    }

    /// Milliseconds on the monotonic clock that spaces the session purges (the
    /// test clock when one is installed).
    fn session_purge_clock_ms(&self) -> i64 {
        match read_hook(&self.purge_clock) {
            Some(clock) => clock(),
            None => i64::try_from(self.started.elapsed().as_millis()).unwrap_or(i64::MAX),
        }
    }
}

/// The routes of every group. A new route group adds one line here.
fn build_routes() -> Routes {
    let mut routes = Routes::new();
    login::register(&mut routes);
    groups::register(&mut routes);
    users::register(&mut routes);
    agents::register(&mut routes);
    agent_configure::register(&mut routes);
    agent_commands::register(&mut routes);
    agent_history::register(&mut routes);
    metrics::register(&mut routes);
    maintenance::register(&mut routes);
    alerts::register(&mut routes);
    settings::register(&mut routes);
    silences::register(&mut routes);
    views::register(&mut routes);
    runbooks::register(&mut routes);
    tenants::register(&mut routes);
    enrollment_token::register(&mut routes);
    routes
}

/// A running server: its runtime and the way to tell it to stop.
struct Running {
    runtime: tokio::runtime::Runtime,
    shutdown: tokio::sync::watch::Sender<bool>,
}

/// REST API server (runs on its own tokio runtime).
pub struct ApiServer {
    api: Arc<Api>,
    routes: Arc<Routes>,
    host: String,
    requested_port: u16,
    bound_port: AtomicU16,
    running: Mutex<Option<Running>>,
}

impl ApiServer {
    /// `login_lockout_ms` / `login_ip_window_ms` configure the login rate
    /// limiter windows; production uses [`DEFAULT_LOGIN_LOCKOUT_MS`] and
    /// [`DEFAULT_LOGIN_IP_WINDOW_MS`], tests shrink them.
    pub fn new(
        store: Arc<dyn Store>,
        zap: Arc<ZapHandler>,
        host: &str,
        port: u16,
        login_lockout_ms: i64,
        login_ip_window_ms: i64,
    ) -> anyhow::Result<Self> {
        log::debug!("Constructing API server host={host} port={port}");
        Ok(Self {
            api: Arc::new(Api::new(store, zap, login_lockout_ms, login_ip_window_ms)?),
            routes: Arc::new(build_routes()),
            host: host.to_string(),
            requested_port: port,
            bound_port: AtomicU16::new(port),
            running: Mutex::new(None),
        })
    }

    /// Non-blocking start. Binds the port before returning, then runs the
    /// accept loop on the server's runtime. Fails when the bind fails, so
    /// `Server::run()` reports a startup failure instead of a running server.
    /// Port 0 binds an OS-assigned port, which stays held by the listening
    /// socket from the bind on, so nothing else can take it.
    pub fn start(&self) -> anyhow::Result<()> {
        let mut running = locked(&self.running);
        if running.is_some() {
            return Ok(());
        }
        let listener = server::bind(&self.host, self.requested_port)?;
        let port = listener.local_addr()?.port();
        self.bound_port.store(port, Ordering::SeqCst);

        let runtime = server::build_runtime()?;
        let (shutdown, shutdown_receiver) = tokio::sync::watch::channel(false);
        {
            let _guard = runtime.enter();
            let listener = tokio::net::TcpListener::from_std(listener)?;
            runtime.spawn(server::accept_loop(
                listener,
                Arc::new(server::Shared {
                    api: Arc::clone(&self.api),
                    routes: Arc::clone(&self.routes),
                }),
                shutdown_receiver,
            ));
        }
        log::info!("Listening on {}:{port}", self.host);
        *running = Some(Running { runtime, shutdown });
        Ok(())
    }

    /// The port being listened on: the constructor's port, or the OS-assigned
    /// one when that was 0. Set by `start()` before it returns.
    pub fn port(&self) -> u16 {
        self.bound_port.load(Ordering::SeqCst)
    }

    /// Stops accepting, lets requests in flight finish (up to ten seconds) and
    /// joins the runtime's threads. Harmless without `start()` or twice.
    pub fn stop(&self) {
        let running = locked(&self.running).take();
        if let Some(running) = running {
            let _ = running.shutdown.send(true);
            running.runtime.shutdown_timeout(Duration::from_secs(10));
            log::debug!("API server threads joined");
        }
    }

    /// The handler-side state, for the server loop and tests.
    pub fn api(&self) -> &Api {
        &self.api
    }

    /// Addresses or CIDR ranges (e.g. "127.0.0.1", "::1", "10.0.0.0/8") of
    /// reverse proxies whose X-Forwarded-For / X-Real-IP headers are trusted
    /// for login throttling. Empty (the default) means the headers are ignored
    /// and the TCP peer address is always used. Invalid entries are skipped
    /// with a warning.
    /// Names the file the built-in admin's first password is kept in
    /// (ADR-0016): a sign-in that replaces that password deletes it.
    pub fn set_initial_password_file(&self, path: PathBuf) {
        write_hook(&self.api.initial_password_file, Some(path));
    }

    pub fn set_trusted_proxies(&self, proxies: &[String]) {
        let mut ranges = Vec::new();
        for entry in proxies {
            match proxy::parse_proxy_range(entry) {
                Some(range) => ranges.push(range),
                None => log::warn!(
                    "Ignoring invalid TRUSTED_PROXIES entry \"{}\"",
                    sanitize_audit_text(entry)
                ),
            }
        }
        locked(&self.api.login).trusted_proxies = ranges;
    }

    /// Test seam: replaces the clock used by the login throttle and installs a
    /// hook that runs right after an attempt's slot is counted (with the
    /// username), so tests can drive window expiry without sleeping. Both are
    /// `None` in production.
    pub fn set_login_test_hooks(&self, clock: Option<Clock>, after_reservation: Option<AfterReservationHook>) {
        write_hook(&self.api.login_clock, clock);
        write_hook(&self.api.after_reservation_hook, after_reservation);
    }

    /// Test seam: runs on the request thread with the user id after a
    /// self-service password change verified the current password and before
    /// the store applies the change, so a test can land an admin reset exactly
    /// in that window. `None` in production.
    pub fn set_password_change_test_hook(&self, after_current_password_verified: Option<PasswordChangeHook>) {
        write_hook(&self.api.password_change_hook, after_current_password_verified);
    }

    /// See [`Api::set_change_window_test_hook`].
    pub fn set_change_window_test_hook(&self, hook: Option<ChangeWindowHook>) {
        self.api.set_change_window_test_hook(hook);
    }

    /// Test seam: replaces the monotonic clock (milliseconds) that spaces the
    /// purges. `None` in production, which uses a steady clock.
    pub fn set_session_purge_clock(&self, clock: Option<Clock>) {
        write_hook(&self.api.purge_clock, clock);
    }

    /// Decides whether an agent can receive a command right now. Without a
    /// check the persisted `connected` flag is used. The server installs a
    /// check backed by its live routes, because after a restart an agent can
    /// still be stored as connected with no route.
    pub fn set_connectivity_check(&self, check: impl Fn(&str) -> bool + Send + Sync + 'static) {
        write_hook(&self.api.connectivity_check, Some(Arc::new(check) as ConnectivityCheck));
    }

    /// Deletes the sessions that expired at or before `now_ms` (wall-clock
    /// time) when at least five minutes passed since the last successful purge
    /// finished. The five minutes are measured on a monotonic clock, so a
    /// wall-clock jump neither stops purges nor runs them back to back, and a
    /// slow purge does not shorten the gap to the next one. A failed purge is
    /// retried on the next call. Safe to call from any thread. Requests call it
    /// opportunistically; the server's periodic job calls it too, so an idle
    /// server still purges.
    pub fn purge_expired_sessions_if_due(&self, now_ms: i64) {
        self.api.purge_expired_sessions_if_due(now_ms);
    }

    /// Drains pending commands (called from the ZeroMQ thread).
    pub fn drain_commands(&self) -> Vec<PendingCommand> {
        self.api.drain_commands()
    }
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        self.stop();
    }
}
