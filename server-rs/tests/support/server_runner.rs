//! Runs a `Server` on a worker thread for tests, capturing any startup or run
//! failure so the test thread can assert on it (port of
//! `test_support/server_runner.hpp`).

use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::config::ServerConfig;
use thewatcher_server::initial_password;
use thewatcher_server::server::Server;
use thewatcher_server::server::startup_signal::StartupSignal;
use thewatcher_server::store::Store;

/// Minimal server configuration for transport-level tests: OS-assigned local
/// ZeroMQ ports, no CURVE keys and an in-memory store. The REST API is not
/// disabled: the server always starts it, and port 0 makes it bind an
/// OS-assigned port. The OS-assigned ports are held by the server from the
/// moment it binds them, so no other process or outgoing connection can take
/// them first; a [`ServerRunner`] copies the actual endpoints into its
/// `config` once it starts.
pub fn make_in_memory_server_config() -> ServerConfig {
    ServerConfig {
        bind_address: "tcp://127.0.0.1:*".to_string(),
        enrollment_address: "tcp://127.0.0.1:*".to_string(),
        api_host: "127.0.0.1".to_string(),
        api_port: 0,
        db_path: ":memory:".to_string(),
        server_public_key: String::new(),
        server_secret_key: String::new(),
        ..ServerConfig::default()
    }
}

pub struct ServerRunner {
    /// The configuration; once startup succeeded it holds the endpoints and API
    /// port the server actually bound.
    pub config: ServerConfig,
    pub server: Arc<Server>,
    pub startup: Arc<StartupSignal>,
    error: Arc<Mutex<Option<String>>>,
    thread: Option<JoinHandle<()>>,
    /// Holds the admin's first password; removed after the server has stopped.
    _config_dir: tempfile::TempDir,
}

impl ServerRunner {
    /// Constructs the server, starts `run()` on a worker thread and waits for
    /// the startup result (`StartupSignal::wait` is a latch, so
    /// `startup.wait()` still returns it afterwards). When startup succeeded,
    /// `config` holds the endpoints and API port the server actually bound, so
    /// a config asking for "tcp://127.0.0.1:*" or API port 0 can be read back
    /// through it. When startup failed, `config` is unchanged and `error()` is
    /// set.
    pub fn new(config: ServerConfig) -> Self {
        // Where a real server's config is: the server keeps its admin's first
        // password beside it (ADR-0016). It is the tests' known one, written
        // there the way an installer's --init-config writes one: a new store
        // gives the admin the password it finds in the file, so
        // `login_as_default_admin` can sign in as it.
        let config_dir = tempfile::tempdir().expect("a config directory");
        let initial_password_file = config_dir.path().join(initial_password::FILE_NAME);
        std::fs::write(&initial_password_file, format!("{}\n", super::INITIAL_ADMIN_PASSWORD))
            .expect("write the admin's first password");
        let server = Arc::new(Server::new(config.clone(), &initial_password_file).expect("construct the server"));
        let startup = Arc::new(StartupSignal::new());
        let error = Arc::new(Mutex::new(None));
        let thread = {
            let server = Arc::clone(&server);
            let startup = Arc::clone(&startup);
            let error = Arc::clone(&error);
            std::thread::spawn(move || {
                if let Err(failure) = server.run(Some(&startup)) {
                    *error.lock().unwrap_or_else(PoisonError::into_inner) = Some(failure.to_string());
                    startup.fail(&failure);
                }
            })
        };
        let mut runner = Self {
            config,
            server,
            startup,
            error,
            thread: Some(thread),
            _config_dir: config_dir,
        };
        if runner.startup.wait().started {
            // Written by the server thread before it signalled startup, which
            // the wait() above synchronises with.
            runner.config.bind_address = runner.server.router_endpoint().to_string();
            runner.config.enrollment_address = runner.server.enrollment_endpoint().to_string();
            runner.config.api_port = i32::from(runner.server.api_port());
        }
        runner
    }

    /// The server's own store, for setting up and checking what a test needs.
    pub fn store(&self) -> &dyn Store {
        self.server.api().store()
    }

    /// The global tenant's enrollment token, which the store made with the
    /// database (ADR-0021).
    pub fn enrollment_token(&self) -> String {
        self.store()
            .get_enrollment_token(GLOBAL_TENANT_ID)
            .expect("read the global tenant's enrollment token")
            .expect("the global tenant has an enrollment token")
            .token
    }

    /// The failure `run()` ended with, if it did.
    pub fn error(&self) -> Option<String> {
        self.error.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Asks the server to stop and joins the worker thread.
    pub fn stop(&mut self) {
        self.server.stop();
        self.join();
    }

    /// Joins the worker thread without asking the server to stop (for servers
    /// whose `run()` already failed).
    pub fn join(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ServerRunner {
    /// Stops the server and joins the worker thread if it is still running.
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.stop();
        }
    }
}
