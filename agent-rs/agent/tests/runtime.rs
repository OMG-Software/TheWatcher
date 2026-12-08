//! Agent runtime behaviour against stub ZeroMQ endpoints: shutdown latency,
//! DISCONNECT, heartbeat independence, config validation, command safety and
//! the CURVE data plane (port of `agent_tests/agent_runtime_test.cpp`). Waits
//! are bounded polls, never fixed sleeps standing in for an event.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use support::*;
use thewatcher::commands::{AckMessage, CommandType, SetIntervalArgs, SetProcessLimitArgs};
use thewatcher::config::AgentConfig;
use thewatcher::crypto::generate_curve_keypair;
use thewatcher::metrics::SystemMetrics;
use thewatcher::proto::{FrameType, pack, unpack};
use thewatcher::stop::StopSource;
use thewatcher_agent::runtime::{Agent, AgentTimings};

const SECOND: Duration = Duration::from_secs(1);

fn make_config(enrollment: &str, server: &str) -> AgentConfig {
    AgentConfig {
        agent_id: "runtime-agent".to_string(),
        enrollment_address: enrollment.to_string(),
        server_address: server.to_string(),
        allow_insecure_cli: true, // the stubs speak plain ZeroMQ
        collection_interval: 300,
        heartbeat_interval: 1,
        process_limit: 5,
        ..AgentConfig::default()
    }
}

fn new_agent(config: AgentConfig) -> Agent {
    Agent::new(config, AgentTimings::default(), StopSource::new()).expect("a valid config")
}

/// Starts the agent and waits until the stub has seen its first heartbeat.
fn start_and_connect(agent: &mut Agent, server: &mut DataStub) -> bool {
    agent.start().expect("the agent starts");
    server.wait_for(Duration::from_secs(10), |s| s.count(FrameType::Heartbeat) >= 1)
}

fn ack_for(server: &DataStub, command_id: &str) -> Option<AckMessage> {
    server.acks().into_iter().find(|ack| ack.command_id == command_id)
}

// ── Construction ─────────────────────────────────────────────────────────────

#[test]
fn given_an_out_of_range_setting_when_the_agent_is_constructed_then_it_fails_naming_the_key() {
    // GIVEN configs with one setting outside its range each
    type Breaker = fn(&mut AgentConfig);
    let cases: [(Breaker, &str); 6] = [
        (
            |c| c.collection_interval = 0,
            "COLLECTION_INTERVAL must be between 1 and 3600",
        ),
        (
            |c| c.collection_interval = 3601,
            "COLLECTION_INTERVAL must be between 1 and 3600",
        ),
        (
            |c| c.heartbeat_interval = 0,
            "HEARTBEAT_INTERVAL must be between 1 and 60",
        ),
        (
            |c| c.heartbeat_interval = 61,
            "HEARTBEAT_INTERVAL must be between 1 and 60",
        ),
        (|c| c.process_limit = 0, "PROCESS_LIMIT must be between 1 and 1000"),
        (|c| c.process_limit = 1001, "PROCESS_LIMIT must be between 1 and 1000"),
    ];

    for (break_it, expected) in cases {
        // WHEN an agent is constructed from it
        let mut config = make_config("tcp://127.0.0.1:1", "tcp://127.0.0.1:2");
        break_it(&mut config);
        let result = Agent::new(config, AgentTimings::default(), StopSource::new());

        // THEN construction fails with the range message
        assert_eq!(result.expect_err("an invalid config").to_string(), expected);
    }
}

#[test]
fn given_settings_at_the_edges_when_the_agent_is_constructed_then_it_succeeds() {
    // GIVEN the smallest and the largest valid settings
    for (collection, heartbeat, limit) in [(1, 1, 1), (3600, 60, 1000)] {
        let mut config = make_config("tcp://127.0.0.1:1", "tcp://127.0.0.1:2");
        config.collection_interval = collection;
        config.heartbeat_interval = heartbeat;
        config.process_limit = limit;

        // WHEN an agent is constructed
        let agent = Agent::new(config, AgentTimings::default(), StopSource::new());

        // THEN it is accepted and has not stopped or connected
        let agent = agent.expect("an edge value is valid");
        assert!(!agent.stop_requested());
        assert!(!agent.connected());
    }
}

// ── Stopping ─────────────────────────────────────────────────────────────────

#[test]
fn given_endpoints_where_nothing_answers_when_a_stop_precedes_start_then_start_returns_at_once_and_the_stop_sticks() {
    // GIVEN an agent pointed at endpoints where nothing answers
    let (enrollment, data) = (ReservedEndpoint::new(), ReservedEndpoint::new());
    let config = make_config(enrollment.endpoint(), data.endpoint());
    let mut agent = new_agent(config);

    // WHEN a stop is requested before start (the signal arrives early)
    agent.stop();
    let began = Instant::now();
    agent.start().expect("start is a no-op after a stop");

    // THEN start returns promptly instead of waiting for enrollment, and the stop sticks
    assert!(began.elapsed() < SECOND);
    assert!(agent.stop_requested());
    assert!(!agent.connected());
}

#[test]
fn given_a_stop_on_the_shared_source_when_the_agent_asks_then_it_reports_the_stop() {
    // GIVEN the StopSource the process owner shares with the agent
    let source = StopSource::new();
    let agent = Agent::new(
        make_config("tcp://127.0.0.1:1", "tcp://127.0.0.1:2"),
        AgentTimings::default(),
        source.clone(),
    )
    .expect("a valid config");

    // WHEN a signal handler requests a stop on the source
    source.request_stop();

    // THEN the agent sees it
    assert!(agent.stop_requested());
}

#[test]
fn given_an_agent_when_stop_is_called_then_the_shared_source_is_stopped_too() {
    // GIVEN an agent and the source the process owner waits on
    let source = StopSource::new();
    let agent = Agent::new(
        make_config("tcp://127.0.0.1:1", "tcp://127.0.0.1:2"),
        AgentTimings::default(),
        source.clone(),
    )
    .expect("a valid config");

    // WHEN the agent stops itself (as a DISCONNECT command does)
    agent.stop();

    // THEN the process owner's source reports the stop
    assert!(source.stop_requested());
}

#[test]
fn given_an_enrollment_server_that_never_answers_when_a_stop_is_requested_then_start_returns_within_a_second() {
    // GIVEN an enrollment server that never answers
    let silent = SilentEnrollmentStub::new();
    let source = StopSource::new();
    let data = ReservedEndpoint::new();
    let config = make_config(silent.endpoint(), data.endpoint());
    let mut agent = Agent::new(config, AgentTimings::default(), source.clone()).expect("a valid config");
    let returned = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&returned);
    let starter = thread::spawn(move || {
        agent.start().expect("a stopped start is not an error");
        flag.store(true, Ordering::SeqCst);
        agent
    });

    // WHEN a stop is requested while the agent waits for approval
    thread::sleep(Duration::from_millis(300)); // let the first request go out
    let requested = Instant::now();
    source.request_stop();

    // THEN start returns within a second
    assert!(eventually(SECOND, Duration::from_millis(10), || returned.load(Ordering::SeqCst)));
    assert!(requested.elapsed() < Duration::from_millis(1500));
    let agent = starter.join().expect("the starter panicked");
    assert!(!agent.connected());
}

#[test]
fn given_an_enrolled_agent_whose_server_is_unreachable_when_it_is_stopped_and_dropped_then_it_finishes_within_two_seconds()
 {
    // GIVEN an enrolled agent whose data endpoint never answers
    let enrollment = EnrollmentStub::new();
    let data = ReservedEndpoint::new();
    let mut config = make_config(enrollment.endpoint(), data.endpoint());
    config.collection_interval = 1;
    let mut agent = new_agent(config);
    agent.start().expect("the agent starts");
    thread::sleep(Duration::from_millis(1500)); // let it try to reach nowhere
    assert!(!agent.connected());

    // WHEN the agent is stopped and dropped
    let began = Instant::now();
    agent.stop();
    drop(agent);

    // THEN it completes within 2 s
    assert!(began.elapsed() < Duration::from_secs(2));
}

// ── Connection ───────────────────────────────────────────────────────────────

#[test]
fn given_an_agent_when_the_server_handshake_completes_then_it_is_connected_and_greets_the_server() {
    // GIVEN a running agent and a stub server
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut agent = new_agent(make_config(enrollment.endpoint(), server.endpoint()));

    // WHEN it starts
    let greeted = start_and_connect(&mut agent, &mut server);

    // THEN it is connected, has sent a heartbeat and a config request, and is not stopping
    assert!(greeted);
    assert!(agent.connected());
    assert!(server.wait_for(Duration::from_secs(5), |s| s.count(FrameType::ConfigRequest) >= 1));
    assert!(!agent.stop_requested());
}

#[test]
fn given_a_connected_agent_when_the_server_goes_away_then_it_reports_the_loss() {
    // GIVEN a connected agent
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut agent = new_agent(make_config(enrollment.endpoint(), server.endpoint()));
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN the server closes its socket
    drop(server);

    // THEN the connection monitor flips connected() back to false
    assert!(eventually(Duration::from_secs(10), Duration::from_millis(50), || {
        !agent.connected()
    }));
}

#[test]
fn given_a_curve_server_when_the_agent_enrolls_with_its_key_then_it_connects_and_persists_the_pin() {
    // GIVEN a CURVE data plane and an enrollment server that presents its key
    let server_keys = generate_curve_keypair().expect("server keys");
    let enrollment = EnrollmentStub::with_key(&server_keys.public_key_z85);
    let mut server = DataStub::curve(&server_keys);
    let dir = tempfile::tempdir().expect("temp dir");
    let config_path = dir.path().join("TheWatcherAgent.conf");
    let mut config = make_config(enrollment.endpoint(), server.endpoint());
    config.allow_insecure_cli = false;
    let keys = generate_curve_keypair().expect("agent keys");
    config.agent_public_key = keys.public_key_z85;
    config.agent_secret_key = keys.secret_key_z85;
    config.config_path = config_path.to_string_lossy().into_owned();
    let mut agent = new_agent(config);

    // WHEN the agent starts
    let greeted = start_and_connect(&mut agent, &mut server);

    // THEN the encrypted connection works, and the learned key pin is in the config file (SEC-08)
    assert!(greeted);
    assert!(agent.connected());
    let saved = AgentConfig::load_or_create(&config_path).expect("the saved config loads");
    assert_eq!(saved.server_public_key, server_keys.public_key_z85);
    assert_eq!(
        saved.server_public_key_fingerprint,
        thewatcher::crypto::server_public_key_fingerprint(&server_keys.public_key_z85)
    );
}

#[test]
fn given_a_curve_server_when_the_enrollment_names_another_key_then_the_agent_never_connects() {
    // GIVEN a CURVE data plane whose key differs from the one enrollment hands out
    let real = generate_curve_keypair().expect("server keys");
    let claimed = generate_curve_keypair().expect("claimed keys");
    let enrollment = EnrollmentStub::with_key(&claimed.public_key_z85);
    let mut server = DataStub::curve(&real);
    let mut config = make_config(enrollment.endpoint(), server.endpoint());
    config.allow_insecure_cli = false;
    let keys = generate_curve_keypair().expect("agent keys");
    config.agent_public_key = keys.public_key_z85;
    config.agent_secret_key = keys.secret_key_z85;
    let mut agent = new_agent(config);

    // WHEN the agent starts
    agent.start().expect("the agent starts");
    let heard = server.wait_for(Duration::from_secs(2), |s| s.count(FrameType::Heartbeat) >= 1);

    // THEN the handshake fails and nothing is delivered
    assert!(!heard);
    assert!(!agent.connected());
}

// ── Commands ─────────────────────────────────────────────────────────────────

#[test]
fn given_a_connected_agent_when_the_server_sends_disconnect_then_it_acks_and_requests_its_own_exit() {
    // GIVEN a running agent connected to a stub server
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let source = StopSource::new();
    let mut agent = Agent::new(
        make_config(enrollment.endpoint(), server.endpoint()),
        AgentTimings::default(),
        source.clone(),
    )
    .expect("a valid config");
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN the server sends DISCONNECT
    server.send_command(CommandType::Disconnect, Vec::new());

    // THEN the agent requests a stop on the shared source and acknowledges the command first
    assert!(eventually(Duration::from_secs(5), Duration::from_millis(10), || {
        server.pump(Duration::from_millis(20));
        agent.stop_requested()
    }));
    server.pump(Duration::from_millis(200));
    assert!(source.stop_requested());
    assert_eq!(server.acks_with(true), 1);
    assert_eq!(ack_for(&server, "cmd-1").expect("the ack").message, "disconnecting");
}

#[test]
fn given_a_connected_agent_when_set_interval_is_out_of_range_then_it_is_refused() {
    // GIVEN a connected agent
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut agent = new_agent(make_config(enrollment.endpoint(), server.endpoint()));
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN the interval is set to 0, then to 4000
    server.send_command(CommandType::SetInterval, pack(&SetIntervalArgs { interval_seconds: 0 }));
    server.send_command(
        CommandType::SetInterval,
        pack(&SetIntervalArgs { interval_seconds: 4000 }),
    );

    // THEN both are acknowledged as failed with the range message
    assert!(server.wait_for(Duration::from_secs(5), |s| s.acks_with(false) == 2));
    assert_eq!(
        ack_for(&server, "cmd-1").expect("first ack").message,
        "collection interval must be between 1 and 3600"
    );
    assert!(!ack_for(&server, "cmd-2").expect("second ack").success);
}

#[test]
fn given_a_connected_agent_when_valid_settings_commands_arrive_then_they_are_acknowledged_as_applied() {
    // GIVEN a connected agent
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut agent = new_agent(make_config(enrollment.endpoint(), server.endpoint()));
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN valid interval and process-limit commands arrive
    server.send_command(
        CommandType::SetInterval,
        pack(&SetIntervalArgs { interval_seconds: 120 }),
    );
    server.send_command(CommandType::SetProcessLimit, pack(&SetProcessLimitArgs { limit: 7 }));

    // THEN each is acked as a success naming the new value
    assert!(server.wait_for(Duration::from_secs(5), |s| s.acks_with(true) == 2));
    assert_eq!(
        ack_for(&server, "cmd-1").expect("first ack").message,
        "interval set to 120"
    );
    assert_eq!(
        ack_for(&server, "cmd-2").expect("second ack").message,
        "process limit set to 7"
    );
}

#[test]
fn given_a_connected_agent_when_set_process_limit_is_out_of_range_then_it_is_refused() {
    // GIVEN a connected agent
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut agent = new_agent(make_config(enrollment.endpoint(), server.endpoint()));
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN the process limit is set to 0
    server.send_command(CommandType::SetProcessLimit, pack(&SetProcessLimitArgs { limit: 0 }));

    // THEN the command is acknowledged as failed
    assert!(server.wait_for(Duration::from_secs(5), |s| s.acks_with(false) == 1));
    assert_eq!(
        ack_for(&server, "cmd-1").expect("the ack").message,
        "process limit must be between 1 and 1000"
    );
}

#[test]
fn given_a_connected_agent_when_a_command_is_unknown_or_malformed_then_each_is_acked_as_failed() {
    // GIVEN a connected agent
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut agent = new_agent(make_config(enrollment.endpoint(), server.endpoint()));
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN a command of an unknown type and a SET_INTERVAL with garbage arguments arrive
    server.send_raw_command(0x7f, Vec::new());
    server.send_command(CommandType::SetInterval, vec![0xff, 0xff]);

    // THEN each is refused with its own reason, and the agent carries on
    assert!(server.wait_for(Duration::from_secs(5), |s| s.acks_with(false) == 2));
    assert_eq!(ack_for(&server, "cmd-1").expect("first ack").message, "unknown command");
    assert_eq!(
        ack_for(&server, "cmd-2").expect("second ack").message,
        "invalid command arguments"
    );
    assert!(!agent.stop_requested());
}

#[test]
fn given_a_connected_agent_when_paused_and_resumed_then_metrics_stop_and_start_again() {
    // GIVEN a connected agent collecting every second
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut config = make_config(enrollment.endpoint(), server.endpoint());
    config.collection_interval = 1;
    let mut agent = new_agent(config);
    assert!(start_and_connect(&mut agent, &mut server));
    assert!(server.wait_for(Duration::from_secs(10), |s| s.count(FrameType::Metrics) >= 1));

    // WHEN it is paused
    server.send_command(CommandType::Pause, Vec::new());
    assert!(server.wait_for(Duration::from_secs(5), |s| s.acks_with(true) == 1));
    server.observe(Duration::from_millis(300)); // let a pass that was already running land
    let during_pause = server.count(FrameType::Metrics);
    server.observe(Duration::from_millis(2500));

    // THEN no metrics arrive while paused
    assert_eq!(server.count(FrameType::Metrics), during_pause);
    assert_eq!(ack_for(&server, "cmd-1").expect("the ack").message, "paused");

    // AND resuming brings them back
    server.send_command(CommandType::Resume, Vec::new());
    assert!(server.wait_for(Duration::from_secs(10), |s| s.count(FrameType::Metrics) > during_pause));
    assert_eq!(ack_for(&server, "cmd-2").expect("the resume ack").message, "resumed");
}

#[test]
fn given_a_connected_agent_when_status_is_requested_then_a_snapshot_with_host_details_and_an_ack_arrive() {
    // GIVEN a connected agent with a long collection interval
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut agent = new_agent(make_config(enrollment.endpoint(), server.endpoint()));
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN the server asks for its status
    server.send_command(CommandType::GetStatus, Vec::new());

    // THEN the agent acks, and a METRICS frame carries this host's identity
    assert!(server.wait_for(Duration::from_secs(10), |s| {
        s.acks_with(true) == 1 && s.count(FrameType::Metrics) >= 1
    }));
    let frame = server.frames_of(FrameType::Metrics).remove(0);
    assert_eq!(frame.agent_id, "runtime-agent");
    let metrics: SystemMetrics = unpack(&frame.payload).expect("a valid snapshot");
    assert_eq!(metrics.hostname, thewatcher::sysinfo::hostname());
    assert_eq!(metrics.platform, thewatcher::sysinfo::platform_string());
    assert!(metrics.uptime_seconds > 0.0);
    assert!(!metrics.top_processes.is_empty());
    assert!(metrics.top_processes.len() <= 5, "the process limit of 5 applies");
    assert_eq!(ack_for(&server, "cmd-1").expect("the ack").message, "status sent");
}

#[test]
fn given_an_agent_collecting_every_second_when_restart_and_status_are_sent_repeatedly_then_every_command_is_acked() {
    // GIVEN an agent collecting every second
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut config = make_config(enrollment.endpoint(), server.endpoint());
    config.collection_interval = 1;
    let mut agent = new_agent(config);
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN RESTART_COLLECTORS and GET_STATUS are sent repeatedly
    let rounds = 20;
    for _ in 0..rounds {
        server.send_command(CommandType::RestartCollectors, Vec::new());
        server.send_command(CommandType::GetStatus, Vec::new());
        server.pump(Duration::from_millis(5));
    }

    // THEN the agent survives and acknowledges every command
    assert!(server.wait_for(Duration::from_secs(60), |s| s.acks_with(true) == 2 * rounds));
    assert!(!agent.stop_requested());
}

// ── Heartbeats and configuration ─────────────────────────────────────────────

#[test]
fn given_a_long_collection_interval_and_slow_heartbeat_when_the_server_lowers_the_heartbeat_then_it_takes_effect_within_seconds()
 {
    // GIVEN an agent with a 300 s collection interval and a 30 s heartbeat
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut config = make_config(enrollment.endpoint(), server.endpoint());
    config.heartbeat_interval = 30;
    let mut agent = new_agent(config);
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN the server lowers the heartbeat interval to 1 s
    server.send_config(300, 1, 5);

    // THEN further heartbeats arrive within a few seconds, not after the old 30 s
    assert!(server.wait_for(Duration::from_secs(6), |s| s.count(FrameType::Heartbeat) >= 3));
    let heartbeat = server.frames_of(FrameType::Heartbeat).remove(0);
    assert_eq!(heartbeat.agent_id, "runtime-agent");
    assert!(heartbeat.payload.is_empty());
}

#[test]
fn given_an_agent_heartbeating_every_second_when_invalid_config_updates_arrive_then_the_previous_values_are_kept() {
    // GIVEN an agent heartbeating every second
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut agent = new_agent(make_config(enrollment.endpoint(), server.endpoint()));
    assert!(start_and_connect(&mut agent, &mut server));

    // WHEN an update with heartbeat 0 and one with a negative interval arrive
    let before = server.count(FrameType::Heartbeat);
    server.send_config(300, 0, 5);
    server.send_config(-1, 1, 5);
    server.observe(Duration::from_millis(2500));

    // THEN heartbeats keep their 1 s cadence instead of flooding
    let during = server.count(FrameType::Heartbeat) - before;
    assert!((1..=5).contains(&during), "{during} heartbeats in 2.5 s");
}

#[test]
fn given_a_paused_agent_polling_for_config_every_200_ms_when_time_passes_then_config_requests_keep_arriving() {
    // GIVEN a paused agent that polls for configuration every 200 ms
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let timings = AgentTimings {
        config_poll_interval: Duration::from_millis(200),
        ..AgentTimings::default()
    };
    let mut agent = Agent::new(
        make_config(enrollment.endpoint(), server.endpoint()),
        timings,
        StopSource::new(),
    )
    .expect("a valid config");
    assert!(start_and_connect(&mut agent, &mut server));
    server.send_command(CommandType::Pause, Vec::new());
    assert!(server.wait_for(Duration::from_secs(5), |s| s.acks_with(true) == 1));

    // WHEN time passes while paused
    let before = server.count(FrameType::ConfigRequest);

    // THEN more config requests keep arriving
    assert!(
        server.wait_for(Duration::from_secs(5), |s| s.count(FrameType::ConfigRequest)
            >= before + 3)
    );
}

#[test]
fn given_a_connected_agent_when_a_valid_config_update_arrives_then_the_new_interval_governs_collection() {
    // GIVEN a connected agent with a 300 s collection interval, which has collected once
    let enrollment = EnrollmentStub::new();
    let mut server = DataStub::new();
    let mut agent = new_agent(make_config(enrollment.endpoint(), server.endpoint()));
    assert!(start_and_connect(&mut agent, &mut server));
    assert!(server.wait_for(Duration::from_secs(10), |s| s.count(FrameType::Metrics) >= 1));
    let before = server.count(FrameType::Metrics);

    // WHEN the server pushes a 1 s interval
    server.send_config(1, 1, 5);

    // THEN snapshots arrive every second from then on
    assert!(server.wait_for(Duration::from_secs(8), |s| s.count(FrameType::Metrics) >= before + 2));
}
