//! End to end: the C++ agent binary against the Rust server (in this process).
//!
//! Ignored by default because it needs the C++ agent. CI and developers run it
//! with
//!
//! ```text
//! THEWATCHER_CPP_AGENT_BIN=/path/to/TheWatcherAgent cargo test -p thewatcher-server --test e2e_cpp_agent -- --ignored
//! ```
//!
//! When it runs, an unset `THEWATCHER_CPP_AGENT_BIN` fails the test: a skipped
//! end-to-end test must never look like a pass. Mirrors
//! `agent-rs/tests/e2e_server.rs` with the roles swapped.

mod support;

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use support::server_fixture::{ServerFixture, ServerFixtureOptions, find_pending_agent, get_json, post_ok};
use thewatcher::config::AgentConfig;
use thewatcher::crypto::generate_curve_keypair;

const AGENT_BIN_VAR: &str = "THEWATCHER_CPP_AGENT_BIN";
/// The agent asks again every 10 s while its enrollment is pending.
const ENROLLMENT_WAIT: Duration = Duration::from_secs(60);
const STEP: Duration = Duration::from_millis(250);
const AGENT_ID: &str = "e2e-cpp-agent";

/// Where scratch directories go. The agent insists that every directory above
/// its config is closed to other users, which the system temp directory and
/// most build trees on Windows are not. `THEWATCHER_E2E_DIR` picks another
/// base; by default Windows uses `%ProgramData%` (whose ACL the agent accepts)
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
/// on drop. The agent itself creates every missing level private
/// (`--init-config`); this only picks the name.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        // The clock alone is not enough: tests of one process start together, and
        // on Windows, where it moves in steps of 100 ns, two could get one directory.
        static CREATED: AtomicU32 = AtomicU32::new(0);
        let number = CREATED.fetch_add(1, Ordering::Relaxed);
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        Self(scratch_root().join(format!(
            "thewatcher-e2e-cpp-agent-{}-{started}-{number}",
            std::process::id()
        )))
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
    child: Child,
    log: PathBuf,
}

impl ChildGuard {
    fn spawn(mut command: Command, log: PathBuf) -> Self {
        let output = File::create(&log).expect("create the agent's log file");
        let child = command
            .stdin(Stdio::null())
            .stdout(output.try_clone().expect("clone the log handle"))
            .stderr(output)
            .spawn()
            .unwrap_or_else(|error| panic!("cannot start the C++ agent: {error}"));
        Self { child, log }
    }

    /// The exit status once the child has ended, without waiting.
    fn exited(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().expect("poll the agent")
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
            eprintln!("--- C++ agent output ---\n{}", self.output());
        }
    }
}

/// Polls `check` until it returns a value or `timeout` passes. `what` names the wait in the failure message.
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

/// The path of the C++ agent binary named by the environment; fails when unset.
fn agent_binary() -> String {
    let binary = std::env::var(AGENT_BIN_VAR).unwrap_or_else(|_| {
        panic!("{AGENT_BIN_VAR} must name the C++ TheWatcherAgent binary; this test cannot run without it")
    });
    assert!(Path::new(&binary).is_file(), "{AGENT_BIN_VAR}={binary} is not a file");
    binary
}

/// The Rust server running in this process with CURVE keys, and a C++ agent
/// configured to enroll with it, with the global tenant's token (ADR-0021).
struct Rig {
    // Dropped in order: the agent dies before the server and its directory go.
    agent: ChildGuard,
    server: ServerFixture,
    config_path: PathBuf,
    _dir: ScratchDir,
}

impl Rig {
    fn start() -> Self {
        let binary = agent_binary();
        let mut server = ServerFixture::new(&ServerFixtureOptions::with_curve(true));
        let startup = server.runner.startup.wait();
        assert!(startup.started, "the server did not start: {}", startup.message);
        assert!(server.login(), "the default admin could not log in");

        let dir = ScratchDir::new();
        // `--init-config` creates the missing directories private, which the
        // agent insists on; then the config it wrote is replaced with ours.
        let config_path = dir.path().join("agent").join("TheWatcherAgent.conf");
        let init = Command::new(&binary)
            .args(["--init-config", "--server-host", "127.0.0.1", "--config"])
            .arg(&config_path)
            .output()
            .expect("run the agent's --init-config");
        assert!(
            init.status.success(),
            "--init-config failed: {}{}",
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );

        // The agent has no server key yet: it must learn and pin it during enrollment.
        let keys = generate_curve_keypair().expect("agent keys");
        let config = AgentConfig {
            agent_id: AGENT_ID.to_string(),
            agent_public_key: keys.public_key_z85,
            agent_secret_key: keys.secret_key_z85,
            server_address: server.runner.config.bind_address.clone(),
            enrollment_address: server.runner.config.enrollment_address.clone(),
            enrollment_token: server.runner.enrollment_token(),
            collection_interval: 1,
            heartbeat_interval: 1,
            ..AgentConfig::default()
        };
        config.save(&config_path).expect("write the agent config");

        let mut command = Command::new(&binary);
        command.arg("--config").arg(&config_path).current_dir(dir.path());
        let agent = ChildGuard::spawn(command, dir.path().join("agent.out"));
        Self {
            agent,
            server,
            config_path,
            _dir: dir,
        }
    }

    /// Waits for the agent's pending enrollment, then approves it with no groups.
    fn approve(&mut self) {
        let Self { agent, server, .. } = self;
        wait_for("the pending enrollment", ENROLLMENT_WAIT, || {
            assert!(agent.exited().is_none(), "the agent exited early:\n{}", agent.output());
            find_pending_agent(&server.client, AGENT_ID)
        });
        assert!(server.approve_default(AGENT_ID), "approving the agent failed");
    }

    /// The latest metrics row the server stored for the agent.
    fn wait_for_metrics(&mut self) -> Value {
        let Self { agent, server, .. } = self;
        wait_for("the agent's metrics in /api/metrics", ENROLLMENT_WAIT, || {
            assert!(agent.exited().is_none(), "the agent exited early:\n{}", agent.output());
            get_json(&server.client, "/api/metrics")?
                .as_array()?
                .iter()
                .find(|row| row["agent_id"] == AGENT_ID)
                .cloned()
        })
    }
}

#[test]
#[ignore = "needs the C++ agent: set THEWATCHER_CPP_AGENT_BIN and run with --ignored"]
fn given_a_running_server_when_the_cpp_agent_is_approved_then_its_metrics_arrive_and_the_key_pin_is_saved() {
    // GIVEN the Rust server with CURVE keys and a C++ agent config pointing at it
    let mut rig = Rig::start();

    // WHEN the agent has enrolled and the test approves the pending enrollment through the REST API
    rig.approve();

    // THEN the agent's metrics appear in GET /api/metrics
    let row = rig.wait_for_metrics();
    assert_eq!(row["metrics"]["hostname"], thewatcher::sysinfo::hostname());

    // AND the agent config has the server key pin persisted
    let saved = AgentConfig::load_or_create(&rig.config_path).expect("the saved agent config loads");
    assert_eq!(saved.server_public_key, rig.server.runner.config.server_public_key);
    assert_eq!(saved.agent_id, AGENT_ID, "enrollment must not change the identity");
}

#[test]
#[ignore = "needs the C++ agent: set THEWATCHER_CPP_AGENT_BIN and run with --ignored"]
fn given_a_connected_cpp_agent_when_the_server_sends_disconnect_then_the_agent_process_exits_cleanly() {
    // GIVEN an approved C++ agent that is delivering metrics
    let mut rig = Rig::start();
    rig.approve();
    rig.wait_for_metrics();

    // WHEN the server sends it a DISCONNECT command
    assert!(
        post_ok(&rig.server.client, &format!("/api/agents/{AGENT_ID}/disconnect")),
        "queueing the disconnect command failed"
    );

    // THEN the agent process exits with status 0 shortly after
    let status = wait_for("the agent to exit", Duration::from_secs(30), || rig.agent.exited());
    assert!(
        status.success(),
        "the agent exited with {status}:\n{}",
        rig.agent.output()
    );
}
