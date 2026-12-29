//! Data-plane tests through a running `Server` with CURVE keys and a stub
//! agent (issues #59, #143, #144, #157, #56). Port of the data-plane scenarios
//! of `integration_tests/server_data_plane_test.cpp`; the log-forging scenario
//! is in `integration_server_log_forging.rs` because it owns the process-wide
//! logger.
//!
//! Maintenance coverage here is limited to the data-plane entry points (a
//! PAUSE command reaching the agent and its ACK arriving); the maintenance
//! scheduling and expiry logic is covered with the status-engine work.

mod support;

use std::ops::Deref;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use support::agent_peer::AgentPeer;
use support::server_fixture::{ServerFixture, ServerFixtureOptions, find_agent, get_json, post_json_created, post_ok};
use support::timing::eventually;
use thewatcher::commands::{CommandMessage, CommandType, ConfigUpdate};
use thewatcher::crypto::{CurveKeyPair, generate_curve_keypair};
use thewatcher::proto::{self, FrameType, LogMatch};
use thewatcher_server::store::AgentRecord;

const WAIT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(50);

struct DataPlaneFixture(ServerFixture);

impl Deref for DataPlaneFixture {
    type Target = ServerFixture;

    fn deref(&self) -> &ServerFixture {
        &self.0
    }
}

impl DataPlaneFixture {
    fn start() -> Self {
        Self::start_with(&ServerFixtureOptions::with_curve(true))
    }

    fn start_with(options: &ServerFixtureOptions) -> Self {
        let mut fixture = ServerFixture::new(options);
        fixture.start_and_login();
        Self(fixture)
    }

    fn connect(&self, keys: &CurveKeyPair, routing_id: &str) -> AgentPeer {
        let config = &self.0.runner.config;
        AgentPeer::connect(&config.bind_address, &config.server_public_key, keys, routing_id)
    }

    fn agent(&self, agent_id: &str) -> Option<Value> {
        find_agent(&self.0.client, agent_id)
    }

    fn last_seen(&self, agent_id: &str) -> i64 {
        self.agent(agent_id)
            .and_then(|agent| agent["last_seen"].as_i64())
            .unwrap_or(0)
    }

    fn wait_for_rows(&self, agent_id: &str, rows: usize) -> bool {
        eventually(|| self.0.metric_rows(agent_id) == rows, WAIT, POLL)
    }

    /// Tenant "Remote", made through the API, with `agent_id` approved in it.
    /// A key is bound in ZAP the way the server binds an approved agent's key
    /// at startup.
    fn agent_in_new_tenant(&self, agent_id: &str, public_key_z85: &str) -> i64 {
        let created = post_json_created(
            &self.0.client,
            "/api/tenants",
            &json!({ "name": "Remote", "admin_login": "boss@remote.test" }),
        )
        .expect("the tenant is created");
        let tenant_id = created["tenant_id"].as_i64().expect("tenant_id");
        let api = self.0.runner.server.api();
        api.store()
            .upsert_agent(&AgentRecord {
                agent_id: agent_id.to_string(),
                tenant_id,
                hostname: format!("{agent_id}-host"),
                curve_public_key_z85: public_key_z85.to_string(),
                approved: true,
                ..AgentRecord::default()
            })
            .expect("store the agent");
        if !public_key_z85.is_empty() {
            api.zap().add_key(public_key_z85, agent_id);
        }
        tenant_id
    }

    /// Suspends or resumes the tenant through the API, as a global admin.
    fn set_suspended(&self, tenant_id: i64, suspended: bool) {
        let action = if suspended { "suspend" } else { "resume" };
        assert!(post_ok(&self.0.client, &format!("/api/tenants/{tenant_id}/{action}")));
    }

    /// Suspends tenant `tenant_id` through the API, and runs `during` inside
    /// the suspension: after its checks, holding the change lock and the
    /// suspension gate, before the flag is stored. The suspension stays there
    /// until the server loop is waiting at the gate, which it asserts.
    ///
    /// The loop also comes to the gate once a second for its offline scan, and
    /// then it has not taken a command that `during` queued. Such a command is
    /// removed here and the result is false: the caller resumes the tenant and
    /// tries again. It is true when no command was left in the queue.
    fn suspend_with_window(&self, tenant_id: i64, during: impl FnOnce()) -> bool {
        // The hook tells the test it is in the window, then waits until the test has seen the loop reach the gate.
        let (entered_tx, entered_rx) = mpsc::channel();
        let (acted_tx, acted_rx) = mpsc::channel();
        let (entered_tx, acted_rx) = (Mutex::new(entered_tx), Mutex::new(acted_rx));
        let id = tenant_id.to_string();
        let api = self.0.runner.server.api();
        api.set_change_window_test_hook(Some(Arc::new(move |route: &str, changed: &str| {
            if route == "suspend_tenant" && changed == id {
                let _ = entered_tx.lock().expect("entered").send(());
                let _ = acted_rx.lock().expect("acted").recv_timeout(WAIT);
            }
        })));
        let client = &self.0.client;
        let taken = thread::scope(|scope| {
            let suspension = scope.spawn(|| post_ok(client, &format!("/api/tenants/{tenant_id}/suspend")));
            entered_rx
                .recv_timeout(WAIT)
                .expect("the suspension reaches its window");
            during();
            let reached = eventually(|| api.suspension_gate_waiters() == 1, WAIT, POLL);
            let taken = api.drain_commands().is_empty();
            let _ = acted_tx.send(());
            assert!(
                suspension.join().expect("the suspension returns"),
                "the tenant is suspended"
            );
            assert!(reached, "the server loop waits at the suspension gate");
            taken
        });
        api.set_change_window_test_hook(None);
        taken
    }

    /// As [`ServerFixture::metric_rows`], read in tenant `tenant_id`.
    fn metric_rows_in(&self, tenant_id: i64, agent_id: &str) -> usize {
        let tenant = tenant_id.to_string();
        self.0
            .client
            .get(
                &format!("/api/metrics/{agent_id}"),
                &[("X-TheWatcher-Tenant", tenant.as_str())],
            )
            .map_or(0, |reply| {
                reply
                    .json()
                    .as_array()
                    .map_or(0, |rows| rows.iter().filter(|row| row["agent_id"] == agent_id).count())
            })
    }

    fn wait_for_rows_in(&self, tenant_id: i64, agent_id: &str, rows: usize) -> bool {
        eventually(|| self.metric_rows_in(tenant_id, agent_id) == rows, WAIT, POLL)
    }

    /// Waits until the server has dropped `agent_id`'s route. It does so when
    /// it drops a frame of a suspended tenant's agent, so once the route is
    /// gone, the frame sent before has been handled.
    fn wait_for_route_dropped(&self, agent_id: &str) -> bool {
        eventually(|| !self.0.runner.server.has_route(agent_id), WAIT, POLL)
    }

    /// Queues a command through the API (empty body).
    fn queue(&self, agent_id: &str, command: &str) -> u16 {
        self.0
            .client
            .post_json(&format!("/api/agents/{agent_id}/{command}"), &[], "")
            .map_or(0, |reply| reply.status)
    }
}

fn keys() -> CurveKeyPair {
    generate_curve_keypair().expect("generate a key pair")
}

/// A CURVE server with an approved agent `dp-agent` connected through a stub peer.
fn connected_agent() -> (DataPlaneFixture, AgentPeer) {
    let fx = DataPlaneFixture::start();
    let keys = keys();
    fx.enroll_and_approve_with_key("dp-agent", &keys.public_key_z85);
    let peer = fx.connect(&keys, "");
    (fx, peer)
}

/// As [`connected_agent`], once the server has stored a METRICS frame from the
/// agent. The API queues a command only for an agent whose route the server has
/// learned and answers 409 otherwise (#54). The route is learned before the
/// frame's metrics are stored, so a stored row means a command can be queued;
/// without the wait the command can reach the API before the frame is handled.
fn reachable_agent() -> (DataPlaneFixture, AgentPeer) {
    let (fx, peer) = connected_agent();
    peer.send_cpu("dp-agent", 5.0);
    assert!(fx.wait_for_rows("dp-agent", 1));
    (fx, peer)
}

// ── Every frame type of an approved agent ────────────────────────────────────

#[test]
fn given_an_approved_agent_when_it_sends_a_metrics_frame_then_the_metrics_are_stored() {
    // GIVEN a CURVE server with an approved agent connected through a stub peer
    let (fx, peer) = connected_agent();

    // WHEN the agent sends a METRICS frame
    peer.send_cpu("dp-agent", 12.0);

    // THEN the metrics are stored
    assert!(fx.wait_for_rows("dp-agent", 1));
}

#[test]
fn given_an_approved_agent_when_it_sends_a_metrics_frame_then_the_agent_is_marked_connected() {
    // GIVEN a CURVE server with an approved agent connected through a stub peer
    let (fx, peer) = connected_agent();

    // WHEN the agent sends a METRICS frame
    peer.send_cpu("dp-agent", 12.0);

    // THEN the agent is marked connected
    assert!(fx.wait_for_rows("dp-agent", 1));
    let agent = fx.agent("dp-agent").expect("the agent is listed");
    assert_eq!(agent["connected"], true);
}

#[test]
fn given_an_approved_agent_when_it_sends_a_heartbeat_frame_then_last_seen_advances_and_no_metrics_are_stored() {
    // GIVEN a CURVE server with an approved agent connected through a stub peer
    let (fx, peer) = connected_agent();
    let before = fx.last_seen("dp-agent");
    std::thread::sleep(Duration::from_millis(50)); // the clock must tick past `before`

    // WHEN the agent sends a HEARTBEAT frame
    peer.send("dp-agent", FrameType::Heartbeat, Vec::new());

    // THEN last_seen advances and no metrics are stored
    assert!(eventually(|| fx.last_seen("dp-agent") > before, WAIT, POLL));
    assert_eq!(fx.metric_rows("dp-agent"), 0);
}

#[test]
fn given_an_approved_agent_when_it_sends_a_config_request_frame_then_it_receives_its_config_update() {
    // GIVEN a CURVE server with an approved agent connected through a stub peer
    let (_fx, peer) = connected_agent();

    // WHEN the agent sends a CONFIG_REQUEST frame
    peer.send("dp-agent", FrameType::ConfigRequest, Vec::new());
    let reply = peer.receive(Duration::from_secs(3));

    // THEN it receives its CONFIG_UPDATE
    let reply = reply.expect("a reply");
    assert_eq!(reply.frame_type, FrameType::ConfigUpdate as u8);
    assert_eq!(reply.agent_id, "dp-agent");
    assert!(proto::unpack::<ConfigUpdate>(&reply.payload).is_ok());
}

#[test]
fn given_a_stored_interval_agents_refuse_when_the_config_is_requested_then_it_has_the_default_interval() {
    for stored in [0, 3601] {
        // GIVEN an approved agent whose stored collection interval is out of range
        let (fx, peer) = connected_agent();
        fx.store().set_agent_collection_interval("dp-agent", stored).unwrap();

        // WHEN the agent asks for its configuration
        peer.send("dp-agent", FrameType::ConfigRequest, Vec::new());
        let reply = peer.receive(Duration::from_secs(3)).expect("a reply");

        // THEN it gets one it accepts, instead of one it refuses as a whole
        let update = proto::unpack::<ConfigUpdate>(&reply.payload).unwrap();
        assert_eq!(update.interval_seconds, 30, "stored {stored}");
    }
}

#[test]
fn given_an_approved_agent_when_it_sends_a_log_match_frame_then_the_match_is_stored() {
    // GIVEN a CURVE server with an approved agent connected through a stub peer
    let (fx, peer) = connected_agent();

    // WHEN the agent sends a LOG_MATCH frame
    let matched = LogMatch {
        indicator_name: "app-errors".to_string(),
        path: "/var/log/app.log".to_string(),
        matched_line: "ERROR something broke".to_string(),
        severity: "red".to_string(),
    };
    peer.send("dp-agent", FrameType::LogMatch, proto::pack(&matched));

    // THEN the match is stored
    assert!(eventually(|| fx.log_matches("dp-agent").len() == 1, WAIT, POLL));
}

#[test]
fn given_an_approved_agent_when_it_sends_a_log_match_frame_then_an_alert_is_raised_on_its_indicator() {
    // GIVEN a CURVE server with an approved agent connected through a stub peer
    let (fx, peer) = connected_agent();

    // WHEN the agent sends a LOG_MATCH frame
    let matched = LogMatch {
        indicator_name: "app-errors".to_string(),
        path: "/var/log/app.log".to_string(),
        matched_line: "ERROR something broke".to_string(),
        severity: "red".to_string(),
    };
    peer.send("dp-agent", FrameType::LogMatch, proto::pack(&matched));

    // THEN an alert is raised on its indicator
    assert!(eventually(|| fx.log_matches("dp-agent").len() == 1, WAIT, POLL));
    assert_alert_raised(&fx, "dp-agent", "app-errors");
}

#[test]
fn given_an_approved_agent_when_it_sends_a_log_match_with_nul_bytes_then_it_is_stored_with_replacements_and_alerts() {
    // GIVEN a CURVE server with an approved agent connected through a stub peer
    let (fx, peer) = connected_agent();

    // WHEN the agent sends a LOG_MATCH whose path and line hold NUL bytes
    let matched = LogMatch {
        indicator_name: "app-errors".to_string(),
        path: "/var/log/a\u{0}b.log".to_string(),
        matched_line: "ERROR bin\u{0}ary".to_string(),
        severity: "red".to_string(),
    };
    peer.send("dp-agent", FrameType::LogMatch, proto::pack(&matched));

    // THEN the match is stored with U+FFFD in place of each NUL, as PostgreSQL
    // can hold it too
    assert!(eventually(|| fx.log_matches("dp-agent").len() == 1, WAIT, POLL));
    let stored = &fx.log_matches("dp-agent")[0];
    assert_eq!(stored["matched_line"], "ERROR bin\u{FFFD}ary", "{stored}");
    assert_eq!(stored["path"], "/var/log/a\u{FFFD}b.log", "{stored}");

    // AND the alert is raised on its indicator
    assert_alert_raised(&fx, "dp-agent", "app-errors");
}

/// Waits for an alert of `agent_id` on `indicator`. The server stores a log
/// match and then raises its alert as a second write, so the match can be
/// visible before the alert is (a fedora-43 aarch64 run of PR 215 read the
/// alerts in between).
fn assert_alert_raised(fx: &ServerFixture, agent_id: &str, indicator: &str) {
    let raised = || {
        get_json(&fx.client, "/api/alerts").is_some_and(|alerts| {
            alerts.as_array().is_some_and(|alerts| {
                alerts
                    .iter()
                    .any(|alert| alert["agent_id"] == agent_id && alert["indicator"] == indicator)
            })
        })
    };
    assert!(
        eventually(raised, WAIT, POLL),
        "no alert of {agent_id} on {indicator}: {:?}",
        get_json(&fx.client, "/api/alerts")
    );
}

/// Waits for the command the server sends to the peer.
fn receive_command(peer: &AgentPeer) -> CommandMessage {
    let command = peer.receive(Duration::from_secs(3)).expect("a command frame");
    assert_eq!(command.frame_type, FrameType::Command as u8);
    proto::unpack::<CommandMessage>(&command.payload).expect("a command message")
}

#[test]
fn given_a_queued_disconnect_command_when_the_agent_acknowledges_it_then_the_agent_is_marked_disconnected() {
    // GIVEN a connected agent with a DISCONNECT command queued
    let (fx, peer) = reachable_agent();
    assert_eq!(fx.queue("dp-agent", "disconnect"), 200);
    let message = receive_command(&peer);
    assert_eq!(message.command_type, CommandType::Disconnect as u8);

    // WHEN the agent acknowledges it
    peer.send_ack("dp-agent", &message, true, "bye");

    // THEN the agent is marked disconnected
    assert!(eventually(
        || fx.agent("dp-agent").is_some_and(|agent| agent["connected"] == false),
        WAIT,
        POLL
    ));
}

#[test]
fn given_a_queued_pause_command_when_the_agent_acknowledges_it_then_the_agent_is_in_maintenance_with_the_command_reason()
 {
    // GIVEN a connected agent with a PAUSE command queued
    let (fx, peer) = reachable_agent();
    assert_eq!(fx.queue("dp-agent", "pause"), 200);
    let message = receive_command(&peer);

    // WHEN the agent acknowledges it
    peer.send_ack("dp-agent", &message, true, "paused");

    // THEN the agent is in maintenance with the command reason
    assert!(eventually(
        || fx
            .agent("dp-agent")
            .is_some_and(|agent| agent["maintenance"] == true && agent["maintenance_reason"] == "command"),
        WAIT,
        POLL
    ));
}

/// [`reachable_agent`], paused by an operator with the PAUSE acknowledged and
/// the ACK handled by the server. The Pause route stores the maintenance flag
/// when it queues the command, so the flag says nothing about the ACK; a
/// PAUSE ACK handled late would put the agent back in maintenance after a
/// Resume. The server handles a peer's frames in order, so a stored row from a
/// METRICS frame sent after the ACK means the ACK was handled.
fn paused_agent() -> (DataPlaneFixture, AgentPeer) {
    let (fx, peer) = reachable_agent();
    assert_eq!(fx.queue("dp-agent", "pause"), 200);
    let pause = receive_command(&peer);
    peer.send_ack("dp-agent", &pause, true, "paused");
    peer.send_cpu("dp-agent", 6.0);
    assert!(fx.wait_for_rows("dp-agent", 2));
    assert_eq!(fx.agent("dp-agent").expect("the agent")["maintenance"], true);
    (fx, peer)
}

#[test]
fn given_a_resume_lost_with_the_connection_when_the_agent_is_heard_from_again_then_it_is_sent_resume_until_it_acknowledges()
 {
    // GIVEN a paused agent resumed by an operator, whose RESUME is lost as its
    // connection drops (it is never acknowledged), and that the offline scan
    // has since marked offline
    let (fx, peer) = paused_agent();
    assert_eq!(fx.queue("dp-agent", "resume"), 200);
    let lost = receive_command(&peer);
    assert_eq!(lost.command_type, CommandType::Resume as u8);
    let store = fx.runner.server.api().store();
    assert!(!store.get_agent("dp-agent").unwrap().unwrap().maintenance);
    store
        .touch_agent("dp-agent", support::api::now_ms(), false, "")
        .expect("mark the agent offline");

    // WHEN it is heard from again
    peer.send_cpu("dp-agent", 7.0);

    // THEN it is sent RESUME again
    let resume = receive_command(&peer);
    assert_eq!(resume.command_type, CommandType::Resume as u8);
    assert_ne!(resume.command_id, lost.command_id);
    // AND once it acknowledges it, nothing more is sent
    peer.send_ack("dp-agent", &resume, true, "resumed");
    assert!(eventually(
        || !fx.runner.server.api().resume_owed("dp-agent"),
        WAIT,
        POLL
    ));
    peer.send_cpu("dp-agent", 8.0);
    assert!(peer.receive(Duration::from_millis(500)).is_none());
}

#[test]
fn given_a_resume_waiting_for_its_ack_when_the_connected_agent_sends_frames_then_it_is_not_sent_again() {
    // GIVEN a paused agent resumed by an operator, its RESUME sent and not yet acknowledged
    let (fx, peer) = paused_agent();
    assert_eq!(fx.queue("dp-agent", "resume"), 200);
    let resume = receive_command(&peer);

    // WHEN the still-connected agent sends more frames
    peer.send_cpu("dp-agent", 7.0);

    // THEN no second RESUME is sent while the first waits for its ACK
    assert!(peer.receive(Duration::from_millis(500)).is_none());
    peer.send_ack("dp-agent", &resume, true, "resumed");
    assert!(eventually(
        || !fx.runner.server.api().resume_owed("dp-agent"),
        WAIT,
        POLL
    ));
}

// ── A command for an agent that has not sent a frame is dropped ──────────────

#[test]
fn given_an_approved_agent_that_has_sent_no_frame_when_a_command_is_queued_and_it_connects_afterwards_then_the_stale_command_is_not_delivered()
 {
    // GIVEN a CURVE server with an approved agent that has sent no frame
    let fx = DataPlaneFixture::start();
    let keys = keys();
    fx.enroll_and_approve_with_key("dp-silent", &keys.public_key_z85);

    // WHEN a command is queued for it and it connects afterwards
    fx.queue("dp-silent", "restart_collectors");
    std::thread::sleep(Duration::from_millis(500)); // let the dispatch pass see no route
    let peer = fx.connect(&keys, "");
    peer.send_cpu("dp-silent", 1.0);

    // THEN the stale command is not delivered
    assert!(peer.receive(Duration::from_secs(1)).is_none());
    assert_eq!(fx.error(), None);
}

// ── Frames that claim another agent's id ─────────────────────────────────────

#[test]
fn given_a_peer_using_an_approved_agents_key_when_it_claims_a_different_agent_id_then_nothing_is_stored_for_either_id()
{
    // GIVEN a CURVE server with an approved agent and a peer using that agent's key
    let fx = DataPlaneFixture::start();
    let keys = keys();
    fx.enroll_and_approve_with_key("dp-real", &keys.public_key_z85);
    let peer = fx.connect(&keys, "");

    // WHEN it claims a different agent_id
    peer.send_cpu("dp-someone-else", 90.0);
    // The legitimate id on the same connection is handled after the forged
    // frame, so once it is stored the forged one has been dealt with.
    peer.send_cpu("dp-real", 1.0);
    assert!(fx.wait_for_rows("dp-real", 1));

    // THEN nothing is stored for the claimed id, and the real id has only its own frame
    assert_eq!(fx.metric_rows("dp-someone-else"), 0);
    assert_eq!(fx.metric_rows("dp-real"), 1);
}

// ── Sessions of a deleted agent (#144, #183) ─────────────────────────────────

/// An approved agent with a live session on `old_keys`, then deleted and approved
/// again with `new_keys`. Returns the fixture, the old session and the row count.
fn deleted_and_reapproved(
    agent_id: &str,
    old_keys: &CurveKeyPair,
    new_keys: &CurveKeyPair,
) -> (DataPlaneFixture, AgentPeer, usize) {
    let fx = DataPlaneFixture::start();
    fx.enroll_and_approve_with_key(agent_id, &old_keys.public_key_z85);
    let old_session = fx.connect(old_keys, "");
    old_session.send_cpu(agent_id, 10.0);
    assert!(fx.wait_for_rows(agent_id, 1));

    let deleted = fx
        .client
        .delete(&format!("/api/agents/{agent_id}"), &[])
        .expect("the API answers the delete");
    assert_eq!(deleted.status, 200);
    // Per-agent_id enrollment rate limit is 10 s.
    std::thread::sleep(Duration::from_secs(11));
    fx.enroll_and_approve_with_key(agent_id, &new_keys.public_key_z85);
    let rows = fx.metric_rows(agent_id);
    (fx, old_session, rows)
}

/// No signal says a dropped frame was dropped; wait out a pass of the loop.
fn grace_for_a_dropped_frame() {
    std::thread::sleep(Duration::from_millis(500));
}

#[test]
fn given_a_deleted_agent_approved_again_with_a_new_key_when_the_old_session_sends_metrics_then_they_are_dropped() {
    // GIVEN an approved agent with a live session on K1, deleted and approved again with K2 (issue #144)
    let (k1, k2) = (keys(), keys());
    let (fx, old_session, rows_before) = deleted_and_reapproved("dp-rotated", &k1, &k2);

    // WHEN the old K1 session sends metrics
    old_session.send_cpu("dp-rotated", 99.0);
    grace_for_a_dropped_frame();

    // THEN they are dropped
    assert_eq!(fx.metric_rows("dp-rotated"), rows_before);
}

#[test]
fn given_a_deleted_agent_approved_again_with_a_new_key_when_a_new_session_connects_then_it_is_accepted() {
    // GIVEN an approved agent with a live session on K1, deleted and approved again with K2 (issue #144)
    let (k1, k2) = (keys(), keys());
    let (fx, _old_session, rows_before) = deleted_and_reapproved("dp-rotated", &k1, &k2);

    // WHEN a new K2 session sends metrics
    let new_session = fx.connect(&k2, "");
    new_session.send_cpu("dp-rotated", 20.0);

    // THEN they are accepted
    assert!(fx.wait_for_rows("dp-rotated", rows_before + 1));
}

#[test]
fn given_a_deleted_agent_approved_again_with_the_same_key_when_the_old_session_sends_metrics_then_they_are_dropped() {
    // GIVEN an approved agent with a live session on K, deleted and approved again with K (issue #183)
    let key = keys();
    let (fx, old_session, rows_before) = deleted_and_reapproved("dp-revived", &key, &key);

    // WHEN the session opened before the deletion sends metrics
    old_session.send_cpu("dp-revived", 99.0);
    grace_for_a_dropped_frame();

    // THEN they are dropped
    assert_eq!(fx.metric_rows("dp-revived"), rows_before);
}

#[test]
fn given_a_deleted_agent_approved_again_with_the_same_key_when_a_new_session_connects_then_it_is_accepted() {
    // GIVEN an approved agent with a live session on K, deleted and approved again with K (issue #183)
    let key = keys();
    let (fx, _old_session, rows_before) = deleted_and_reapproved("dp-revived", &key, &key);

    // WHEN a new session with the same key sends metrics
    let new_session = fx.connect(&key, "");
    new_session.send_cpu("dp-revived", 20.0);

    // THEN they are accepted
    assert!(fx.wait_for_rows("dp-revived", rows_before + 1));
}

// ── A reconnecting agent replaces its dead connection (#143) ─────────────────

/// An agent whose old connection is still open on the server under the same
/// routing id, and a fresh connection under that id.
fn reconnected() -> (DataPlaneFixture, AgentPeer, AgentPeer) {
    let fx = DataPlaneFixture::start();
    let keys = keys();
    fx.enroll_and_approve_with_key("dp-reconnect", &keys.public_key_z85);
    let dead = fx.connect(&keys, "dp-reconnect");
    dead.send_cpu("dp-reconnect", 10.0);
    assert!(fx.wait_for_rows("dp-reconnect", 1));
    let fresh = fx.connect(&keys, "dp-reconnect");
    (fx, dead, fresh)
}

#[test]
fn given_an_old_connection_still_open_when_the_agent_reconnects_with_the_same_routing_id_then_the_new_connection_is_served()
 {
    // GIVEN an agent whose old connection is still open on the server under the same routing id
    let (fx, _dead, fresh) = reconnected();

    // WHEN the agent reconnects with the same routing id and sends metrics
    fresh.send_cpu("dp-reconnect", 20.0);

    // THEN the new connection is served
    assert!(fx.wait_for_rows("dp-reconnect", 2));
}

#[test]
fn given_an_old_connection_still_open_when_the_agent_reconnects_with_the_same_routing_id_then_a_command_reaches_the_new_connection()
 {
    // GIVEN an agent whose old connection is still open on the server under the same routing id
    let (fx, _dead, fresh) = reconnected();

    // WHEN the agent reconnects with the same routing id and sends metrics, and a command is queued
    fresh.send_cpu("dp-reconnect", 20.0);
    assert!(fx.wait_for_rows("dp-reconnect", 2));
    fx.queue("dp-reconnect", "restart_collectors");

    // THEN a command reaches the new connection
    assert!(fresh.receive(Duration::from_secs(3)).is_some());
}

// ── Route expiry ────────────────────────────────────────────────────────────

/// A server with `offline_after_seconds` saved, an agent `dp-agent` with a
/// `heartbeat`-second heartbeat whose route the server has learned, and a
/// second connection to the database.
fn routed_agent(offline_after_seconds: i32, heartbeat: i32) -> (DataPlaneFixture, AgentPeer, rusqlite::Connection) {
    let fx = DataPlaneFixture::start_with(&ServerFixtureOptions {
        offline_after_seconds: Some(offline_after_seconds),
        ..ServerFixtureOptions::with_curve(true)
    });
    let keys = keys();
    fx.enroll_and_approve_with_key("dp-agent", &keys.public_key_z85);
    let db = rusqlite::Connection::open(fx.scratch_dir().join("thewatcher.db")).unwrap();
    db.execute(
        "UPDATE agents SET heartbeat_interval=?1 WHERE agent_id='dp-agent';",
        [heartbeat],
    )
    .unwrap();
    let peer = fx.connect(&keys, "");
    peer.send_cpu("dp-agent", 5.0);
    assert!(fx.wait_for_rows("dp-agent", 1));
    assert!(fx.runner.server.has_route("dp-agent"), "the route is learned");
    (fx, peer, db)
}

/// Waits up to 10 s for commands to `dp-agent` to be refused (its route gone).
fn commands_refused(fx: &DataPlaneFixture) -> bool {
    eventually(
        || fx.queue("dp-agent", "get_status") == 409,
        Duration::from_secs(10),
        Duration::from_millis(250),
    )
}

#[test]
fn given_offline_detection_disabled_when_a_connected_agent_falls_silent_then_its_route_expires_and_commands_are_refused()
 {
    // GIVEN a server with offline detection off (offline_after_seconds 0) and
    // an agent with a one-second heartbeat whose route the server has learned
    let (fx, peer, _db) = routed_agent(0, 1);

    // WHEN the agent, still connected, sends nothing for more than three heartbeats
    let refused = commands_refused(&fx);

    // THEN its route is dropped all the same, and commands are refused
    assert!(refused, "the silent agent's route expires with offline detection off");
    drop(peer);
}

#[test]
fn given_an_offline_scan_that_keeps_failing_when_a_connected_agent_falls_silent_then_its_route_still_expires() {
    // GIVEN offline detection on (base 1 s), an agent with a one-second
    // heartbeat whose route the server has learned, and a database that
    // refuses to mark any agent offline, so every offline scan fails
    let (fx, peer, db) = routed_agent(1, 1);
    db.execute_batch(
        "CREATE TRIGGER refuse_offline BEFORE UPDATE OF connected ON agents          WHEN NEW.connected=0 BEGIN SELECT RAISE(ABORT,'injected fault'); END;",
    )
    .unwrap();

    // WHEN the agent, still connected, sends nothing for more than three heartbeats
    let refused = commands_refused(&fx);

    // THEN its route is dropped although marking it offline fails
    assert!(refused, "the route expires even when the offline scan fails");
    drop(peer);
}

#[test]
fn given_settings_the_server_can_no_longer_read_when_a_connected_agent_falls_silent_then_its_route_still_expires() {
    // GIVEN offline detection on (base 1 s), an agent with a one-second
    // heartbeat whose route the server has learned, and a settings table that
    // goes away, so the offline scan and the route timeout read both fail
    let (fx, peer, db) = routed_agent(1, 1);
    db.execute_batch("ALTER TABLE server_settings RENAME TO server_settings_away;")
        .unwrap();

    // WHEN the agent, still connected, sends nothing for more than three heartbeats
    let refused = commands_refused(&fx);

    // THEN its route is dropped with the route timeouts last read
    assert!(refused, "the route expires even when the settings cannot be read");
    drop(peer);
}

#[test]
fn given_a_silent_agent_whose_heartbeat_interval_is_lowered_when_the_new_route_timeout_passes_then_its_route_expires() {
    // GIVEN offline detection off and an agent whose route was learned with a
    // 60-second heartbeat (a three-minute route timeout)
    let (fx, peer, db) = routed_agent(0, 60);

    // WHEN its heartbeat interval is lowered to one second while it sends nothing
    db.execute("UPDATE agents SET heartbeat_interval=1 WHERE agent_id='dp-agent';", [])
        .unwrap();
    let refused = commands_refused(&fx);

    // THEN the route timeout follows the stored interval: the route expires
    // after three seconds of silence, not three minutes
    assert!(refused, "the route timeout uses the heartbeat interval stored now");
    drop(peer);
}

#[test]
fn given_an_api_change_holding_the_change_lock_when_a_silent_agents_route_times_out_then_it_outlives_the_change_and_its_command_is_sent()
 {
    // GIVEN offline detection off, an agent with a one-second heartbeat (a
    // three-second route timeout) whose route the server has learned, and an
    // API change holding the change lock, as a command route does from the
    // command's admission to its queueing
    let (fx, peer, _db) = routed_agent(0, 1);
    let api = fx.runner.server.api();
    let held = api.change_lock();

    // WHEN the agent sends nothing for longer than its route timeout while the
    // change holds the lock, and the change then queues its command and ends
    std::thread::sleep(Duration::from_millis(4500));
    let kept = fx.runner.server.has_route("dp-agent");
    api.enqueue_command(
        "dp-agent",
        CommandMessage {
            command_type: CommandType::GetStatus as u8,
            command_id: "admitted-before-expiry".to_string(),
            args: Vec::new(),
        },
    );
    drop(held);

    // THEN the route is not expired under the change, the admitted command is
    // sent on it, and the route expires once the change is over
    assert!(kept, "the route expired while an API change held the change lock");
    let command = receive_command(&peer);
    assert_eq!(command.command_id, "admitted-before-expiry");
    assert!(
        eventually(
            || !fx.runner.server.has_route("dp-agent"),
            Duration::from_secs(10),
            POLL
        ),
        "the route expires after the change"
    );
}

// ── Agents of a suspended tenant (ADR-0018) ──────────────────────────────────

#[test]
fn given_a_connected_agent_of_a_tenant_when_the_tenant_is_suspended_and_resumed_then_the_same_session_delivers_again() {
    // GIVEN a CURVE server with an approved agent of tenant Remote, connected and delivering
    let fx = DataPlaneFixture::start();
    let keys = keys();
    let tenant = fx.agent_in_new_tenant("dp-remote", &keys.public_key_z85);
    let session = fx.connect(&keys, "");
    session.send_cpu("dp-remote", 10.0);
    assert!(fx.wait_for_rows_in(tenant, "dp-remote", 1));

    // WHEN the tenant is suspended and the session sends metrics
    fx.set_suspended(tenant, true);
    session.send_cpu("dp-remote", 20.0);
    assert!(
        fx.wait_for_route_dropped("dp-remote"),
        "the frame sent while suspended is handled"
    );

    // THEN they are dropped
    assert_eq!(fx.metric_rows_in(tenant, "dp-remote"), 1);

    // WHEN the tenant is resumed and the same session sends metrics
    fx.set_suspended(tenant, false);
    session.send_cpu("dp-remote", 30.0);

    // THEN they are stored, with no new handshake
    assert!(fx.wait_for_rows_in(tenant, "dp-remote", 2));
}

#[test]
fn given_a_server_without_curve_and_an_agent_of_a_tenant_when_the_tenant_is_suspended_then_its_frames_are_dropped_until_it_is_resumed()
 {
    // GIVEN a server without CURVE keys and an approved agent of tenant Remote, delivering through a plain peer
    let fx = DataPlaneFixture::start_with(&ServerFixtureOptions::with_curve(false));
    let tenant = fx.agent_in_new_tenant("dp-plain", "");
    let peer = AgentPeer::connect_plain(&fx.runner.config.bind_address, "");
    peer.send_cpu("dp-plain", 10.0);
    assert!(fx.wait_for_rows_in(tenant, "dp-plain", 1));

    // WHEN the tenant is suspended and the agent sends metrics
    fx.set_suspended(tenant, true);
    peer.send_cpu("dp-plain", 20.0);
    assert!(
        fx.wait_for_route_dropped("dp-plain"),
        "the frame sent while suspended is handled"
    );

    // THEN they are dropped, though no key stands between the agent and the server
    assert_eq!(fx.metric_rows_in(tenant, "dp-plain"), 1);

    // WHEN the tenant is resumed and the agent sends metrics
    fx.set_suspended(tenant, false);
    peer.send_cpu("dp-plain", 30.0);

    // THEN they are stored again
    assert!(fx.wait_for_rows_in(tenant, "dp-plain", 2));
}

#[test]
fn given_a_command_queued_for_an_agent_while_its_tenant_is_being_suspended_when_the_suspension_is_stored_then_it_is_never_sent()
 {
    // GIVEN a CURVE server with an approved agent of tenant Remote whose route the server has learned
    let fx = DataPlaneFixture::start();
    let keys = keys();
    let tenant = fx.agent_in_new_tenant("dp-remote", &keys.public_key_z85);
    let session = fx.connect(&keys, "");
    session.send_cpu("dp-remote", 10.0);
    assert!(fx.wait_for_rows_in(tenant, "dp-remote", 1));
    let api = fx.runner.server.api();
    let command = |command_id: &str| CommandMessage {
        command_type: CommandType::GetStatus as u8,
        command_id: command_id.to_string(),
        args: Vec::new(),
    };

    // WHEN a command admitted while the tenant was active is queued, and the server loop takes it, while the
    // suspension is under way but not yet stored
    let taken = (0..5).any(|_| {
        let taken = fx.suspend_with_window(tenant, || {
            api.enqueue_command("dp-remote", command("admitted-before-suspension"));
        });
        if !taken {
            fx.set_suspended(tenant, false);
        }
        taken
    });
    assert!(
        taken,
        "the server loop takes the command while the suspension is under way"
    );

    // THEN it is not sent on the route the server still knew, and the route is dropped
    assert!(fx.wait_for_route_dropped("dp-remote"));
    assert!(session.receive(Duration::from_secs(1)).is_none());

    // WHEN the tenant is resumed, the agent sends again, and a command is queued
    fx.set_suspended(tenant, false);
    session.send_cpu("dp-remote", 20.0);
    assert!(fx.wait_for_rows_in(tenant, "dp-remote", 2));
    api.enqueue_command("dp-remote", command("after-resume"));

    // THEN it is sent
    assert_eq!(receive_command(&session).command_id, "after-resume");
}

#[test]
fn given_an_agent_whose_frame_arrives_while_its_tenant_is_being_suspended_when_the_suspension_is_stored_then_the_frame_is_dropped()
 {
    // GIVEN a server without CURVE keys and an approved agent of tenant Remote, delivering through a plain peer
    let fx = DataPlaneFixture::start_with(&ServerFixtureOptions::with_curve(false));
    let tenant = fx.agent_in_new_tenant("dp-plain", "");
    let peer = AgentPeer::connect_plain(&fx.runner.config.bind_address, "");
    peer.send_cpu("dp-plain", 10.0);
    assert!(fx.wait_for_rows_in(tenant, "dp-plain", 1));

    // WHEN the agent sends metrics, which the server loop reads, while the suspension is under way but not yet
    // stored
    fx.suspend_with_window(tenant, || peer.send_cpu("dp-plain", 20.0));

    // THEN the frame is handled as the suspended tenant's: dropped, with the route
    assert!(fx.wait_for_route_dropped("dp-plain"));
    assert_eq!(fx.metric_rows_in(tenant, "dp-plain"), 1);
}
