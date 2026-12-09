//! A running `Server` on isolated local endpoints with its own scratch
//! database directory and an HTTP client for the REST API (port of
//! `test_support/server_fixture.hpp`).

use std::ops::{Deref, DerefMut};
use std::time::Duration;

use serde_json::{Value, json};
use thewatcher::crypto::generate_curve_keypair;
use thewatcher_server::config::ServerConfig;

use super::api::{HttpClient, HttpReply, login_as, login_as_default_admin};
use super::enrollment_client::{encode_enrollment, exchange_enrollment_within, make_enroll_request};
use super::server_runner::ServerRunner;
use super::timing::eventually;

/// How long the enrollment helpers wait for the server's reply. Every caller
/// expects one, so a reply returns at once and only a broken server waits
/// this long; it is generous because a loaded CI runner has taken over 2
/// seconds to store an enrollment. Tests that expect no reply call the
/// enrollment client with their own, shorter timeout.
const ENROLLMENT_REPLY_TIMEOUT_MS: i32 = 10_000;

#[derive(Debug, Clone, Default)]
pub struct ServerFixtureOptions {
    /// Generate a fresh CURVE keypair for the data plane (otherwise CURVE is off).
    pub curve: bool,
    /// Pre-shared enrollment token (empty = none required).
    pub enrollment_token: String,
    /// The config's `offline_after_seconds`, when not the default.
    pub offline_after_seconds: Option<i32>,
}

impl ServerFixtureOptions {
    pub fn with_curve(enabled: bool) -> Self {
        Self {
            curve: enabled,
            ..Self::default()
        }
    }

    pub fn with_enrollment_token(token: &str) -> Self {
        Self {
            enrollment_token: token.to_string(),
            ..Self::default()
        }
    }
}

/// The scratch directory is a private base, so it is created before, and
/// removed after, the server that stores its database in it (fields drop in
/// declaration order).
pub struct ServerFixture {
    pub runner: ServerRunner,
    pub client: HttpClient,
    dir: tempfile::TempDir,
}

impl Deref for ServerFixture {
    type Target = ServerRunner;

    fn deref(&self) -> &ServerRunner {
        &self.runner
    }
}

impl DerefMut for ServerFixture {
    fn deref_mut(&mut self) -> &mut ServerRunner {
        &mut self.runner
    }
}

impl Default for ServerFixture {
    fn default() -> Self {
        Self::new(&ServerFixtureOptions::default())
    }
}

/// Builds a config with OS-assigned ZeroMQ endpoints and HTTP port (the
/// runner reads the actual ones back into `config`) and a SQLite file in
/// `dir`. Adds a CURVE keypair when `options.curve` is set, and the
/// enrollment token.
fn make_config(dir: &std::path::Path, options: &ServerFixtureOptions) -> ServerConfig {
    let mut config = ServerConfig {
        bind_address: "tcp://127.0.0.1:*".to_string(),
        enrollment_address: "tcp://127.0.0.1:*".to_string(),
        api_host: "127.0.0.1".to_string(),
        api_port: 0,
        db_path: dir.join("thewatcher.db").to_string_lossy().into_owned(),
        ..ServerConfig::default()
    };
    if options.curve {
        let keys = generate_curve_keypair().expect("generate the server keys");
        config.server_public_key = keys.public_key_z85;
        config.server_secret_key = keys.secret_key_z85;
    }
    config.enrollment_token.clone_from(&options.enrollment_token);
    if let Some(seconds) = options.offline_after_seconds {
        config.offline_after_seconds = seconds;
    }
    config
}

impl ServerFixture {
    pub fn new(options: &ServerFixtureOptions) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("thewatcher-server-test-")
            .tempdir()
            .expect("create a scratch directory");
        let runner = ServerRunner::new(make_config(dir.path(), options));
        // The runner has already waited for startup, so config.api_port is the
        // port the API actually bound.
        let client = HttpClient::new(u16::try_from(runner.config.api_port).unwrap_or(0));
        Self { runner, client, dir }
    }

    pub fn scratch_dir(&self) -> &std::path::Path {
        self.dir.path()
    }

    pub fn login_as(&mut self, username: &str, password: &str) -> bool {
        login_as(&mut self.client, username, password)
    }

    /// Logs in as the built-in admin, retrying while the server comes up (or
    /// while a busy host makes the Argon2 verification slow).
    pub fn login(&mut self) -> bool {
        self.login_within(Duration::from_secs(20))
    }

    pub fn login_within(&mut self, timeout: Duration) -> bool {
        let client = &mut self.client;
        eventually(|| login_as_default_admin(client), timeout, Duration::from_millis(100))
    }

    /// Asserts the server came up cleanly, then logs in as the default admin.
    pub fn start_and_login(&mut self) {
        let result = self.runner.startup.wait();
        assert!(result.started, "the server did not start: {}", result.message);
        assert_eq!(self.runner.error(), None, "run() failed");
        assert!(self.login(), "the default admin could not log in");
    }

    /// A client for the API that has not logged in.
    pub fn anonymous_client(&self) -> HttpClient {
        HttpClient::new(u16::try_from(self.runner.config.api_port).unwrap_or(0))
    }

    /// Enrolls `agent_id` over the enrollment socket with a fresh keypair.
    /// False when the server does not reply.
    pub fn enroll_agent(&self, agent_id: &str, hostname: &str) -> bool {
        let keys = generate_curve_keypair().expect("generate the agent keys");
        let request = make_enroll_request(agent_id, &keys.public_key_z85, hostname);
        exchange_enrollment_within(
            &self.runner.config.enrollment_address,
            &encode_enrollment(&request),
            ENROLLMENT_REPLY_TIMEOUT_MS,
        )
        .is_some()
    }

    /// Enrolls `agent_id` and approves it with `approve_body` (JSON).
    pub fn enroll_and_approve(&self, agent_id: &str, hostname: &str, approve_body: &str) -> bool {
        self.enroll_agent(agent_id, hostname) && self.approve(agent_id, approve_body)
    }

    /// Enrolls and approves with the default hostname and no groups.
    pub fn enroll_and_approve_default(&self, agent_id: &str) -> bool {
        self.enroll_and_approve(agent_id, "enroll-test-host", r#"{"group_ids":[]}"#)
    }

    /// Approves `agent_id` through the API. True only when the server answers 200.
    pub fn approve(&self, agent_id: &str, body: &str) -> bool {
        self.client
            .post_json(&format!("/api/agents/{agent_id}/approve"), &[], body)
            .is_some_and(|reply| reply.status == 200)
    }

    pub fn approve_default(&self, agent_id: &str) -> bool {
        self.approve(agent_id, r#"{"group_ids":[]}"#)
    }

    /// Rejects `agent_id` through the API. True only when the server answers 200.
    pub fn reject(&self, agent_id: &str) -> bool {
        self.client
            .post_json(&format!("/api/agents/{agent_id}/reject"), &[], "")
            .is_some_and(|reply| reply.status == 200)
    }
}

// ── JSON helpers over the REST API (the free functions of the C++ tests) ────

/// The body of a 200 response, or `None`.
pub fn get_json(client: &HttpClient, path: &str) -> Option<Value> {
    ok_body(client.get(path, &[]), 200)
}

pub fn post_json_ok(client: &HttpClient, path: &str, body: &Value) -> Option<Value> {
    ok_body(client.post_json(path, &[], &body.to_string()), 200)
}

/// POST expecting HTTP 201 Created (used by the views and runbooks endpoints).
pub fn post_json_created(client: &HttpClient, path: &str, body: &Value) -> Option<Value> {
    ok_body(client.post_json(path, &[], &body.to_string()), 201)
}

pub fn post_ok(client: &HttpClient, path: &str) -> bool {
    client.post_json(path, &[], "").is_some_and(|reply| reply.status == 200)
}

pub fn put_json_ok(client: &HttpClient, path: &str, body: &Value) -> bool {
    client
        .put_json(path, &[], &body.to_string())
        .is_some_and(|reply| reply.status == 200)
}

pub fn put_json_error(client: &HttpClient, path: &str, body: &Value) -> bool {
    client
        .put_json(path, &[], &body.to_string())
        .is_some_and(|reply| reply.status == 400)
}

pub fn delete_ok(client: &HttpClient, path: &str) -> bool {
    client.delete(path, &[]).is_some_and(|reply| reply.status == 200)
}

fn ok_body(reply: Option<HttpReply>, status: u16) -> Option<Value> {
    let reply = reply?;
    (reply.status == status).then(|| reply.json())
}

/// The entry of `GET <path>` (an array) whose `agent_id` is `agent_id`.
fn find_by_agent_id(client: &HttpClient, path: &str, agent_id: &str) -> Option<Value> {
    get_json(client, path)?
        .as_array()?
        .iter()
        .find(|entry| entry["agent_id"] == agent_id)
        .cloned()
}

pub fn find_agent(client: &HttpClient, agent_id: &str) -> Option<Value> {
    find_by_agent_id(client, "/api/agents", agent_id)
}

pub fn find_pending_agent(client: &HttpClient, agent_id: &str) -> Option<Value> {
    find_by_agent_id(client, "/api/pending-enrollments", agent_id)
}

/// The `metrics` object of the latest metrics row of `agent_id`.
pub fn find_metrics(client: &HttpClient, agent_id: &str) -> Option<Value> {
    find_by_agent_id(client, "/api/metrics", agent_id).map(|row| row["metrics"].clone())
}

/// `{"group_ids": [..]}` as the approve route takes it.
pub fn group_ids_body(group_ids: &[i64]) -> String {
    json!({ "group_ids": group_ids }).to_string()
}

// ── Data-plane helpers shared by the integration tests ──────────────────────

impl ServerFixture {
    /// Enrolls `agent_id` over the enrollment socket with a given key (no CURVE there by design).
    pub fn enroll_with_key(&self, agent_id: &str, public_key_z85: &str) -> bool {
        let request = make_enroll_request(agent_id, public_key_z85, "identity-test-host");
        exchange_enrollment_within(
            &self.runner.config.enrollment_address,
            &encode_enrollment(&request),
            ENROLLMENT_REPLY_TIMEOUT_MS,
        )
        .is_some()
    }

    /// Enrolls `agent_id` with `keys` and approves it (no groups), asserting both worked.
    pub fn enroll_and_approve_with_key(&self, agent_id: &str, public_key_z85: &str) {
        assert!(
            self.enroll_with_key(agent_id, public_key_z85),
            "no enrollment reply for {agent_id}"
        );
        assert!(self.approve_default(agent_id), "approving {agent_id} failed");
    }

    /// Number of rows `GET /api/metrics/<agent_id>` lists for the agent.
    pub fn metric_rows(&self, agent_id: &str) -> usize {
        get_json(&self.client, &format!("/api/metrics/{agent_id}")).map_or(0, |rows| {
            rows.as_array()
                .map_or(0, |rows| rows.iter().filter(|row| row["agent_id"] == agent_id).count())
        })
    }

    /// Number of rows of the latest-metrics listing `GET /api/metrics` that belong to the agent.
    pub fn latest_metric_rows(&self, agent_id: &str) -> usize {
        get_json(&self.client, "/api/metrics").map_or(0, |rows| {
            rows.as_array()
                .map_or(0, |rows| rows.iter().filter(|row| row["agent_id"] == agent_id).count())
        })
    }

    /// The agent's log matches, or an empty list.
    pub fn log_matches(&self, agent_id: &str) -> Vec<Value> {
        get_json(&self.client, &format!("/api/agents/{agent_id}/log-matches"))
            .and_then(|matches| matches.as_array().cloned())
            .unwrap_or_default()
    }
}
