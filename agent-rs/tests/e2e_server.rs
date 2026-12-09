//! End to end: the Rust agent binary against the real server binary
//! (server-rs), each in its own process.
//!
//! Ignored by default because it needs the server built. CI and developers run it with
//!
//! ```text
//! THEWATCHER_SERVER_BIN=/path/to/TheWatcherServer cargo test -p thewatcher-agent --test e2e_server -- --ignored
//! ```
//!
//! When it runs, an unset `THEWATCHER_SERVER_BIN` fails the test: a skipped
//! end-to-end test must never look like a pass.

// ureq::Error is large; this test code returns it unboxed for simplicity.
#![allow(clippy::result_large_err)]

use std::fs::{self, File};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use thewatcher::config::AgentConfig;
use thewatcher::crypto::{generate_curve_keypair, generate_hex_token};

const SERVER_BIN_VAR: &str = "THEWATCHER_SERVER_BIN";
/// The server's built-in administrator. Its default password opens no session
/// (ADR-0014): the first sign-in replaces it with [`ADMIN_PASSWORD`].
const ADMIN_USER: &str = "thewatcher";
const DEFAULT_ADMIN_PASSWORD: &str = "look_at_me";
const ADMIN_PASSWORD: &str = "e2e-admin-pass";
/// The agent asks again every 10 s while its enrollment is pending.
const ENROLLMENT_WAIT: Duration = Duration::from_secs(60);
const STEP: Duration = Duration::from_millis(250);
/// How many times the server is started, each time on new ports, before the
/// test gives up. A port is free when it is chosen but must be released for
/// the server to bind it, and another process can take it in between: the
/// server then exits while starting, and the next attempt picks new ports.
const SERVER_START_ATTEMPTS: u32 = 3;

/// A free loopback port, held by the returned listener until it is dropped:
/// the ports the server needs are then distinct, and no one else can take
/// them before the server starts.
fn reserve_port() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let port = listener.local_addr().expect("local address").port();
    (listener, port)
}

/// Where scratch directories go. The server insists that every directory above
/// its config is closed to other users, which the system temp directory and
/// most build trees on Windows are not. `THEWATCHER_E2E_DIR` picks another
/// base; by default Windows uses `%ProgramData%` (whose ACL the server accepts)
/// and everything else the temp directory (`/tmp` is sticky).
fn scratch_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("THEWATCHER_E2E_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(windows)
        && let Some(dir) = std::env::var_os("ProgramData")
    {
        return PathBuf::from(dir);
    }
    std::env::temp_dir()
}

/// A scratch directory path that does not exist yet, removed with its contents
/// on drop. The server itself creates every missing level private
/// (`--init-config`); this only picks the name.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        Self(scratch_root().join(format!("thewatcher-e2e-{}-{unique}", std::process::id())))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A child process that is killed and reaped when dropped, whatever happens to the test.
struct ChildGuard {
    name: &'static str,
    child: Child,
    log: PathBuf,
}

impl ChildGuard {
    fn spawn(name: &'static str, mut command: Command, log: PathBuf) -> Self {
        let output = File::create(&log).expect("create the child's log file");
        let child = command
            .stdin(Stdio::null())
            .stdout(output.try_clone().expect("clone the log handle"))
            .stderr(output)
            .spawn()
            .unwrap_or_else(|error| panic!("cannot start {name}: {error}"));
        Self { name, child, log }
    }

    /// The exit status once the child has ended, without waiting.
    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().expect("poll the child")
    }

    fn output(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("--- {} output ---\n{}", self.name, self.output());
        }
    }
}

/// A blocking client for the server's REST API, logged in as the default admin.
struct Api {
    agent: ureq::Agent,
    base: String,
    cookie: String,
}

impl Api {
    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, ureq::Error> {
        let mut request = self.agent.request(method, &format!("{}{path}", self.base));
        if !self.cookie.is_empty() {
            request = request.set("Cookie", &self.cookie);
        }
        let response = match body {
            Some(body) => request
                .set("Content-Type", "application/json")
                .send_string(&body.to_string())?,
            None if method == "POST" => request.set("Content-Type", "application/json").send_string("{}")?,
            None => request.call()?,
        };
        let text = response.into_string().unwrap_or_default();
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    fn get(&self, path: &str) -> Result<Value, ureq::Error> {
        self.request("GET", path, None)
    }

    fn post(&self, path: &str, body: Option<&Value>) -> Result<Value, ureq::Error> {
        self.request("POST", path, body)
    }

    /// Logs in and keeps the `tw_session` cookie. Unsafe requests carry no
    /// `Origin` header, so the server's cross-origin check does not apply.
    /// The new password is tried first, so a retry still signs in when the
    /// reply to the sign-in that replaced the default one was lost.
    fn login(base: &str) -> Result<Self, ureq::Error> {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();
        let sign_in = |body: Value| {
            agent
                .post(&format!("{base}/api/login"))
                .set("Content-Type", "application/json")
                .send_string(&body.to_string())
        };
        let response = match sign_in(json!({ "username": ADMIN_USER, "password": ADMIN_PASSWORD })) {
            Err(ureq::Error::Status(401, _)) => sign_in(json!({
                "username": ADMIN_USER,
                "password": DEFAULT_ADMIN_PASSWORD,
                "new_password": ADMIN_PASSWORD,
            }))?,
            other => other?,
        };
        let cookie = response
            .all("Set-Cookie")
            .iter()
            .find_map(|value| value.split(';').next().filter(|pair| pair.starts_with("tw_session=")))
            .expect("the login sets a tw_session cookie")
            .to_string();
        Ok(Self {
            agent,
            base: base.to_string(),
            cookie,
        })
    }
}

/// Polls `check` until it returns a value or `timeout` passes. `what` names the
/// wait in the failure message; `alive` ends the wait early with the reason.
fn wait_for<T>(what: &str, timeout: Duration, mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(STEP);
    }
}

/// A running server process in a temp directory, with its REST API client.
struct Server {
    // Dropped in order: the server dies before its directory goes.
    _process: ChildGuard,
    api: Api,
    enrollment: String,
    data: String,
    token: String,
    public_key: String,
    dir: ScratchDir,
}

impl Server {
    fn start() -> Self {
        let binary = std::env::var(SERVER_BIN_VAR).unwrap_or_else(|_| {
            panic!("{SERVER_BIN_VAR} must name the TheWatcherServer binary; this test cannot run without it")
        });
        assert!(Path::new(&binary).is_file(), "{SERVER_BIN_VAR}={binary} is not a file");

        let dir = ScratchDir::new();
        let keys = generate_curve_keypair().expect("server keys");
        let token = generate_hex_token(16).expect("enrollment token");
        // `--init-config` creates the missing directories private, which the
        // server insists on; then the config it wrote is replaced with ours.
        let config_path = dir.path().join("server").join("TheWatcherServer.conf");
        let db_path = dir.path().join("server").join("thewatcher.db");
        let init = Command::new(&binary)
            .arg("--init-config")
            .arg("--config")
            .arg(&config_path)
            .arg("--db-path")
            .arg(&db_path)
            .output()
            .expect("run the server's --init-config");
        assert!(
            init.status.success(),
            "--init-config failed: {}{}",
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );

        let mut last_output = String::new();
        for attempt in 1..=SERVER_START_ATTEMPTS {
            let reservations = [reserve_port(), reserve_port(), reserve_port()];
            let [data_port, enrollment_port, api_port] = reservations.each_ref().map(|(_, port)| *port);
            fs::write(
                &config_path,
                format!(
                    "BIND_ADDRESS=tcp://127.0.0.1:{data_port}\n\
                     ENROLLMENT_ADDRESS=tcp://127.0.0.1:{enrollment_port}\n\
                     API_HOST=127.0.0.1\n\
                     API_PORT={api_port}\n\
                     DB_PATH={}\n\
                     ENROLLMENT_TOKEN={token}\n\
                     SERVER_PUBLIC_KEY={}\n\
                     SERVER_SECRET_KEY={}\n",
                    db_path.display(),
                    keys.public_key_z85,
                    keys.secret_key_z85
                ),
            )
            .expect("write the server config");

            let mut command = Command::new(&binary);
            command.arg("--config").arg(&config_path).current_dir(dir.path());
            // Free the ports for the server just before it binds them.
            drop(reservations);
            let log = dir.path().join(format!("server-{attempt}.out"));
            let mut process = ChildGuard::spawn("server", command, log);

            // Some(None): the server exited before its API answered.
            let base = format!("http://127.0.0.1:{api_port}");
            let started = wait_for("the server's API to accept a login", Duration::from_secs(30), || {
                if process.exited().is_some() {
                    return Some(None);
                }
                Api::login(&base).ok().map(Some)
            });
            if let Some(api) = started {
                return Self {
                    _process: process,
                    api,
                    enrollment: format!("tcp://127.0.0.1:{enrollment_port}"),
                    data: format!("tcp://127.0.0.1:{data_port}"),
                    token,
                    public_key: keys.public_key_z85,
                    dir,
                };
            }
            last_output = process.output();
            eprintln!(
                "The server exited while starting (attempt {attempt} of {SERVER_START_ATTEMPTS}); \
                 trying again on new ports:\n{last_output}"
            );
        }
        panic!("the server exited while starting, {SERVER_START_ATTEMPTS} times; the last time:\n{last_output}");
    }

    /// Writes an agent config that enrolls here and returns its path. The agent
    /// has no server key yet: it must learn and pin it during enrollment.
    fn write_agent_config(&self, agent_id: &str) -> PathBuf {
        let keys = generate_curve_keypair().expect("agent keys");
        let path = self.dir.path().join("agent").join("TheWatcherAgent.conf");
        let config = AgentConfig {
            agent_id: agent_id.to_string(),
            agent_public_key: keys.public_key_z85,
            agent_secret_key: keys.secret_key_z85,
            server_address: self.data.clone(),
            enrollment_address: self.enrollment.clone(),
            enrollment_token: self.token.clone(),
            collection_interval: 1,
            heartbeat_interval: 1,
            ..AgentConfig::default()
        };
        config.save(&path).expect("write the agent config");
        path
    }

    fn start_agent(&self, config_path: &Path) -> ChildGuard {
        let mut command = Command::new(env!("CARGO_BIN_EXE_TheWatcherAgent"));
        command.arg("--config").arg(config_path);
        ChildGuard::spawn("agent", command, self.dir.path().join("agent.out"))
    }

    /// Waits for the agent's pending enrollment, then approves it with no groups.
    fn approve(&self, agent: &mut ChildGuard, agent_id: &str) {
        wait_for("the pending enrollment", ENROLLMENT_WAIT, || {
            assert!(agent.exited().is_none(), "the agent exited early:\n{}", agent.output());
            let pending = self.api.get("/api/pending-enrollments").ok()?;
            pending
                .as_array()?
                .iter()
                .any(|entry| entry["agent_id"] == agent_id)
                .then_some(())
        });
        self.api
            .post(
                &format!("/api/agents/{agent_id}/approve"),
                Some(&json!({ "group_ids": [] })),
            )
            .expect("approve the agent");
    }

    /// The latest metrics the server stored for `agent_id`.
    fn metrics_of(&self, agent_id: &str) -> Option<Value> {
        let all = self.api.get("/api/metrics").ok()?;
        all.as_array()?.iter().find(|row| row["agent_id"] == agent_id).cloned()
    }
}

#[test]
#[ignore = "needs the server binary: set THEWATCHER_SERVER_BIN and run with --ignored"]
fn given_a_running_server_when_the_agent_is_approved_then_its_metrics_arrive_and_the_key_pin_is_saved() {
    // GIVEN a running server with CURVE keys and an enrollment token, and an agent config pointing at it
    let server = Server::start();
    let agent_id = "e2e-agent-metrics";
    let config_path = server.write_agent_config(agent_id);
    let mut agent = server.start_agent(&config_path);

    // WHEN the agent has enrolled and the test approves the pending enrollment through the REST API
    server.approve(&mut agent, agent_id);

    // THEN the agent's metrics appear in GET /api/metrics
    let row = wait_for("the agent's metrics in /api/metrics", ENROLLMENT_WAIT, || {
        assert!(agent.exited().is_none(), "the agent exited early:\n{}", agent.output());
        server.metrics_of(agent_id)
    });
    assert_eq!(row["metrics"]["hostname"], thewatcher::sysinfo::hostname());
    assert_eq!(row["metrics"]["platform"], thewatcher::sysinfo::platform_string());

    // AND the agent config has the server key pin persisted
    let saved = AgentConfig::load_or_create(&config_path).expect("the saved agent config loads");
    assert_eq!(saved.server_public_key, server.public_key);
    assert_eq!(
        saved.server_public_key_fingerprint,
        thewatcher::crypto::server_public_key_fingerprint(&server.public_key)
    );
    assert_eq!(saved.agent_id, agent_id, "enrollment must not change the identity");
}

#[test]
#[ignore = "needs the server binary: set THEWATCHER_SERVER_BIN and run with --ignored"]
fn given_a_connected_agent_when_the_server_sends_disconnect_then_the_agent_process_exits_cleanly() {
    // GIVEN an approved agent that is delivering metrics
    let server = Server::start();
    let agent_id = "e2e-agent-disconnect";
    let config_path = server.write_agent_config(agent_id);
    let mut agent = server.start_agent(&config_path);
    server.approve(&mut agent, agent_id);
    wait_for("the agent's metrics in /api/metrics", ENROLLMENT_WAIT, || {
        assert!(agent.exited().is_none(), "the agent exited early:\n{}", agent.output());
        server.metrics_of(agent_id)
    });

    // WHEN the server sends it a DISCONNECT command
    server
        .api
        .post(&format!("/api/agents/{agent_id}/disconnect"), None)
        .expect("queue the disconnect command");

    // THEN the agent process exits with status 0 shortly after
    let status = wait_for("the agent to exit", Duration::from_secs(30), || agent.exited());
    assert!(status.success(), "the agent exited with {status}:\n{}", agent.output());
}
