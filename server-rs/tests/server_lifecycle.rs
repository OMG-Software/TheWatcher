//! Server lifecycle: startup, failure reporting, stop, OS-assigned ports and
//! the loop surviving bad stored settings. Port of
//! `server_tests/server_lifecycle_test.cpp`.

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::background_call::BackgroundCall;
use support::enrollment_client::{PLACEHOLDER_KEY, enroll, make_enroll_request};
use support::server_runner::{ServerRunner, make_in_memory_server_config};
use support::timing::eventually;
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::config::ServerConfig;
use thewatcher_server::initial_password;
use thewatcher_server::server::Server;
use thewatcher_server::server::startup_signal::StartupSignal;
use thewatcher_server::setting_parse::parse_int_setting;
use thewatcher_server::store::{AgentRecord, AlertRecord, SessionRecord, make_store};

/// Server configuration that asks the OS for both ZeroMQ ports.
fn os_assigned_config() -> ServerConfig {
    ServerConfig {
        bind_address: "tcp://127.0.0.1:*".to_string(),
        enrollment_address: "tcp://127.0.0.1:*".to_string(),
        api_port: 0,
        ..make_in_memory_server_config()
    }
}

/// The port at the end of "tcp://host:port"; 0 when it is not a number.
fn port_of(endpoint: &str) -> u16 {
    endpoint
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .unwrap_or(0)
}

/// Runs `server` on a worker thread; the thread's result is the run result.
fn run_on_thread(server: &Arc<Server>, startup: &Arc<StartupSignal>) -> std::thread::JoinHandle<()> {
    let server = Arc::clone(server);
    let startup = Arc::clone(startup);
    std::thread::spawn(move || {
        if let Err(error) = server.run(Some(&startup)) {
            startup.fail(&error);
        }
    })
}

#[test]
fn given_the_linked_zeromq_library_when_curve_support_is_queried_then_curve_is_available_for_encrypted_agent_traffic() {
    // GIVEN the linked ZeroMQ library
    // WHEN CURVE support is queried
    let has_curve = zmq::has("curve");

    // THEN CURVE is available for encrypted agent traffic
    assert_eq!(has_curve, Some(true));
}

#[test]
fn given_a_running_server_with_an_empty_store_when_an_unknown_agent_sends_its_first_enrollment_request_then_the_response_keeps_the_agent_pending()
 {
    // GIVEN a running server with an empty store
    let runner = ServerRunner::new(make_in_memory_server_config());
    assert!(runner.startup.wait().started);
    assert_eq!(runner.error(), None);

    // WHEN an unknown agent sends its first enrollment request
    let response = enroll(
        &runner.config.enrollment_address,
        &make_enroll_request(
            "pending-agent",
            PLACEHOLDER_KEY,
            "pending-host",
            &runner.enrollment_token(),
        ),
    )
    .expect("the server answers the enrollment");

    // THEN the response keeps the agent pending
    assert!(!response.approved);
    assert_eq!(response.message, "pending approval");
}

fn invalid_bind_runner() -> ServerRunner {
    let config = ServerConfig {
        bind_address: "tcp://127.0.0.1:not-a-port".to_string(),
        ..make_in_memory_server_config()
    };
    ServerRunner::new(config)
}

#[test]
fn given_a_server_configured_with_an_invalid_zmq_bind_address_when_it_is_started_then_the_startup_signal_reports_failure_instead_of_success()
 {
    // GIVEN a server configured with an invalid ZMQ bind address
    // WHEN the server is started on a worker thread
    let mut runner = invalid_bind_runner();
    let result = runner.startup.wait();
    runner.join();

    // THEN the startup signal reports failure instead of success
    assert!(!result.started);
    assert!(runner.error().is_some(), "run() should have returned the bind failure");
}

#[test]
fn given_a_server_configured_with_an_invalid_zmq_bind_address_when_it_is_started_then_the_failure_message_is_available_to_the_foreground_runner()
 {
    // GIVEN a server configured with an invalid ZMQ bind address
    // WHEN the server is started on a worker thread
    let mut runner = invalid_bind_runner();
    let result = runner.startup.wait();
    runner.join();

    // THEN the failure message is available to the foreground runner
    assert!(!result.message.is_empty());
}

/// Counts the rows of the sessions table through the test's own connection.
fn stored_session_count(path: &str) -> i64 {
    let connection = rusqlite::Connection::open(path).expect("open the database");
    connection
        .query_row("SELECT COUNT(*) FROM sessions;", [], |row| row.get(0))
        .expect("count the sessions")
}

#[test]
fn given_a_database_holding_an_expired_session_when_the_server_runs_with_no_request_then_the_periodic_maintenance_removes_it()
 {
    // GIVEN a database holding an expired session and a server that receives no requests
    let dir = tempfile::tempdir().expect("scratch directory");
    let db_path = dir.path().join("idle.db").to_string_lossy().into_owned();
    {
        let store = make_store("sqlite", &db_path, &crate::support::initial_admin_password).expect("open the store");
        store
            .create_session(&SessionRecord {
                token: "long-expired".to_string(),
                user_id: 1, // the bootstrapped admin
                created_at: 1,
                expires_at: 2, // long past
                ..SessionRecord::default()
            })
            .expect("store the session");
    }
    assert_eq!(stored_session_count(&db_path), 1);
    let config = ServerConfig {
        db_path: db_path.clone(),
        ..make_in_memory_server_config()
    };

    // WHEN the server runs with no login or session request
    let runner = ServerRunner::new(config);
    assert!(runner.startup.wait().started);

    // THEN the periodic maintenance removes the expired session
    assert!(
        eventually(
            || stored_session_count(&db_path) == 0,
            Duration::from_secs(10),
            Duration::from_millis(100)
        ),
        "the expired session was still stored after 10 s"
    );
}

#[test]
fn given_a_server_told_to_stop_before_run_is_entered_when_run_is_started_afterwards_then_run_returns_on_its_own_instead_of_serving_until_killed()
 {
    // GIVEN a server that is told to stop before run() is entered (issue #84)
    let config_dir = tempfile::tempdir().expect("a config directory");
    let initial_password_file = config_dir.path().join(initial_password::FILE_NAME);
    let server =
        Arc::new(Server::new(make_in_memory_server_config(), &initial_password_file).expect("construct the server"));
    server.stop();

    // WHEN run() is started afterwards
    let startup = Arc::new(StartupSignal::new());
    let finished = {
        let server = Arc::clone(&server);
        let startup = Arc::clone(&startup);
        BackgroundCall::new(move || server.run(Some(&startup)))
    };

    // THEN run() returns on its own instead of serving until killed
    let returned = finished.wait_for(Duration::from_secs(5));
    if !returned {
        server.stop(); // let the worker end before the failure unwinds
    }
    assert!(
        returned,
        "run() did not return within 5 s of a stop requested before it started"
    );
    assert!(finished.get().is_ok());
}

fn server_with_corrupt_settings() -> (tempfile::TempDir, ServerRunner) {
    let dir = tempfile::tempdir().expect("scratch directory");
    let db_path = dir.path().join("bad-settings.db").to_string_lossy().into_owned();
    {
        let store = make_store("sqlite", &db_path, &crate::support::initial_admin_password).expect("open the store");
        store
            .set_tenant_settings(GLOBAL_TENANT_ID, &[("escalation_timeout_seconds", "not-a-number")])
            .expect("store the setting");
        store
            .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.enabled", "true")])
            .expect("store the setting");
        store
            .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.hour", "eight")])
            .expect("store the setting");
    }
    let config = ServerConfig {
        db_path,
        ..make_in_memory_server_config()
    };
    let runner = ServerRunner::new(config);
    assert!(runner.startup.wait().started);
    (dir, runner)
}

#[test]
fn given_numeric_settings_holding_text_when_the_periodic_checks_have_run_more_than_once_then_no_error_escaped_run() {
    // GIVEN a database whose numeric settings hold non-numeric text and a running server (issue #47)
    let (_dir, runner) = server_with_corrupt_settings();

    // WHEN the periodic checks have run more than once
    // (no signal says a tick ran; the tick is once a second, so wait out two of them)
    std::thread::sleep(Duration::from_millis(2500));

    // THEN no error escaped run()
    assert_eq!(runner.error(), None);
}

#[test]
fn given_numeric_settings_holding_text_when_the_periodic_checks_have_run_more_than_once_then_the_server_is_still_serving()
 {
    // GIVEN a database whose numeric settings hold non-numeric text and a running server (issue #47)
    let (_dir, runner) = server_with_corrupt_settings();

    // WHEN the periodic checks have run more than once
    std::thread::sleep(Duration::from_millis(2500));

    // THEN the server is still serving
    let response = enroll(
        &runner.config.enrollment_address,
        &make_enroll_request(
            "survivor",
            PLACEHOLDER_KEY,
            "enroll-test-host",
            &runner.enrollment_token(),
        ),
    );
    assert!(response.is_some(), "the enrollment socket did not answer");
}

#[test]
fn given_stored_numbers_when_parsed_then_a_valid_number_is_used_as_is() {
    // GIVEN stored values and a default (issue #47)
    // WHEN they are parsed
    // THEN a valid number is used as is
    assert_eq!(parse_int_setting("3600", 5, "test"), 3600);
    assert_eq!(parse_int_setting("-1", 5, "test"), -1);
}

#[test]
fn given_stored_text_empty_trailing_junk_and_overflow_when_parsed_then_the_default_is_used() {
    // GIVEN stored values that are not whole numbers and a default (issue #47)
    // WHEN they are parsed
    // THEN text, empty, trailing junk and overflow yield the default
    assert_eq!(parse_int_setting("abc", 5, "test"), 5);
    assert_eq!(parse_int_setting("", 5, "test"), 5);
    assert_eq!(parse_int_setting("12abc", 5, "test"), 5);
    assert_eq!(parse_int_setting("99999999999999999999", 5, "test"), 5);
}

/// A server on OS-assigned ports, running on its own thread, stopped on drop.
struct OsAssignedServer {
    server: Arc<Server>,
    startup: Arc<StartupSignal>,
    worker: Option<std::thread::JoinHandle<()>>,
    /// Holds the admin's first password (ADR-0016).
    _config_dir: tempfile::TempDir,
}

impl OsAssignedServer {
    fn start() -> Self {
        let config_dir = tempfile::tempdir().expect("a config directory");
        let initial_password_file = config_dir.path().join(initial_password::FILE_NAME);
        let server = Arc::new(Server::new(os_assigned_config(), &initial_password_file).expect("construct the server"));
        let startup = Arc::new(StartupSignal::new());
        let worker = Some(run_on_thread(&server, &startup));
        Self {
            server,
            startup,
            worker,
            _config_dir: config_dir,
        }
    }
}

impl Drop for OsAssignedServer {
    fn drop(&mut self) {
        self.server.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn given_a_server_asked_for_os_assigned_ports_when_startup_succeeds_then_both_endpoints_are_concrete_and_the_api_has_a_port()
 {
    // GIVEN a server configured with tcp://127.0.0.1:* for both ZeroMQ addresses and API port 0
    let running = OsAssignedServer::start();

    // WHEN startup succeeds
    let result = running.startup.wait();
    assert!(result.started, "{}", result.message);

    // THEN both endpoints are concrete with a non-zero port, and the API has a port
    assert!(port_of(running.server.router_endpoint()) > 0);
    assert!(port_of(running.server.enrollment_endpoint()) > 0);
    assert_ne!(running.server.router_endpoint(), running.server.enrollment_endpoint());
    assert!(running.server.api_port() > 0);
}

#[test]
fn given_a_server_asked_for_os_assigned_ports_when_startup_succeeds_then_a_client_gets_an_enrollment_reply_on_the_reported_endpoint()
 {
    // GIVEN a server configured with tcp://127.0.0.1:* for both ZeroMQ addresses and API port 0
    let running = OsAssignedServer::start();

    // WHEN startup succeeds
    assert!(running.startup.wait().started);

    // THEN a client gets an enrollment reply on the reported enrollment endpoint
    let response = enroll(
        running.server.enrollment_endpoint(),
        &make_enroll_request("os-port-agent", PLACEHOLDER_KEY, "os-port-host", ""),
    )
    .expect("the server answers on its reported enrollment endpoint");
    assert!(!response.approved);
}

#[test]
fn given_two_servers_with_os_assigned_ports_when_both_have_started_then_their_router_enrollment_and_api_ports_are_all_different()
 {
    // GIVEN two servers configured with tcp://127.0.0.1:* and API port 0
    let first = ServerRunner::new(os_assigned_config());
    let second = ServerRunner::new(os_assigned_config());

    // WHEN both have started
    assert!(first.startup.wait().started);
    assert!(second.startup.wait().started);

    // THEN their ROUTER, enrollment and API ports are all different
    assert_ne!(first.server.router_endpoint(), second.server.router_endpoint());
    assert_ne!(first.server.enrollment_endpoint(), second.server.enrollment_endpoint());
    assert_ne!(first.server.api_port(), second.server.api_port());
}

#[test]
fn given_two_servers_with_os_assigned_ports_when_both_have_started_then_each_answers_enrollment_on_its_own_endpoint() {
    // GIVEN two servers configured with tcp://127.0.0.1:* and API port 0
    let first = ServerRunner::new(os_assigned_config());
    let second = ServerRunner::new(os_assigned_config());

    // WHEN both have started
    assert!(first.startup.wait().started);
    assert!(second.startup.wait().started);

    // THEN each answers enrollment on its own endpoint
    for runner in [&first, &second] {
        let response = enroll(
            runner.server.enrollment_endpoint(),
            &make_enroll_request("side-by-side", PLACEHOLDER_KEY, "host", &runner.enrollment_token()),
        );
        assert!(
            response.is_some(),
            "a server did not answer its own enrollment endpoint"
        );
    }
}

// ── Each tenant's own escalation timeout (ADR-0018) ──────────────────────────

#[test]
fn given_tenants_with_their_own_escalation_timeouts_when_the_server_ticks_then_only_the_active_tenant_past_its_timeout_escalates()
 {
    // GIVEN three tenants, each with an agent and an open alert two minutes old:
    // the global tenant on the default hour, tenant B on 60 s, and tenant C on
    // 60 s but suspended
    let dir = tempfile::tempdir().expect("scratch directory");
    let db_path = dir.path().join("escalation.db").to_string_lossy().into_owned();
    let two_minutes_ago = thewatcher_server::server::now_ms() - 120_000;
    let mut alert_ids = Vec::new();
    {
        let store = make_store("sqlite", &db_path, &crate::support::initial_admin_password).expect("open the store");
        let tenant_b = store.create_tenant("B", 1).expect("create").expect("a free name");
        let tenant_c = store.create_tenant("C", 1).expect("create").expect("a free name");
        for tenant in [tenant_b, tenant_c] {
            store
                .set_tenant_settings(tenant, &[("escalation_timeout_seconds", "60")])
                .expect("store the setting");
        }
        assert_eq!(store.set_tenant_suspended(tenant_c, true).expect("suspend"), 1);
        for (tenant_id, agent_id) in [
            (GLOBAL_TENANT_ID, "agent-global"),
            (tenant_b, "agent-b"),
            (tenant_c, "agent-c"),
        ] {
            store
                .upsert_agent(&AgentRecord {
                    agent_id: agent_id.to_string(),
                    tenant_id,
                    approved: true,
                    ..AgentRecord::default()
                })
                .expect("store the agent");
            let id = store
                .insert_alert(&AlertRecord {
                    agent_id: agent_id.to_string(),
                    indicator: "cpu".to_string(),
                    old_status: "green".to_string(),
                    new_status: "red".to_string(),
                    created_at: two_minutes_ago,
                    ..AlertRecord::default()
                })
                .expect("store the alert");
            alert_ids.push(id);
        }
    }
    let config = ServerConfig {
        db_path: db_path.clone(),
        ..make_in_memory_server_config()
    };
    let runner = ServerRunner::new(config);
    assert!(runner.startup.wait().started);
    let store = make_store("sqlite", &db_path, &crate::support::initial_admin_password).expect("open the store");
    let escalated = |alert_id: i64| {
        store
            .get_alert(alert_id)
            .expect("read")
            .expect("the alert")
            .escalated_at
            > 0
    };

    // WHEN the server's once-a-second checks run
    // THEN tenant B's alert escalates
    assert!(eventually(
        || escalated(alert_ids[1]),
        Duration::from_secs(5),
        Duration::from_millis(50)
    ));
    // AND the global tenant's (within its hour) and suspended tenant C's do not
    assert!(!escalated(alert_ids[0]));
    assert!(!escalated(alert_ids[2]));
    assert_eq!(runner.error(), None);
}
