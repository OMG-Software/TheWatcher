//! Data-plane identity: an approved agent cannot act as, or receive the
//! commands of, another agent (issues #141, SEC-04, SEC-05, SEC-07). Port of
//! `integration_tests/server_identity_test.cpp`.

mod support;

use std::time::Duration;

use support::agent_peer::AgentPeer;
use support::server_fixture::{ServerFixture, ServerFixtureOptions, get_json};
use support::timing::eventually;
use thewatcher::crypto::{CurveKeyPair, generate_curve_keypair};
use thewatcher::proto::FrameType;

const WAIT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(50);
/// The per-source enrollment rate limit (SEC-05) is 1 s.
const SOURCE_RATE_LIMIT: Duration = Duration::from_millis(1100);

fn keys() -> CurveKeyPair {
    generate_curve_keypair().expect("generate a key pair")
}

/// A running server (CURVE unless disabled), logged in as the default admin.
fn start(with_curve: bool) -> ServerFixture {
    let mut fx = ServerFixture::new(&ServerFixtureOptions::with_curve(with_curve));
    fx.start_and_login();
    fx
}

fn connect(fx: &ServerFixture, keys: &CurveKeyPair, routing_id: &str) -> AgentPeer {
    let config = &fx.runner.config;
    AgentPeer::connect(&config.bind_address, &config.server_public_key, keys, routing_id)
}

/// The server's two-agent setup: both approved, the second enrollment spaced out.
fn two_agents(fx: &ServerFixture, first: (&str, &CurveKeyPair), second: (&str, &CurveKeyPair)) {
    fx.enroll_and_approve_with_key(first.0, &first.1.public_key_z85);
    std::thread::sleep(SOURCE_RATE_LIMIT);
    fx.enroll_and_approve_with_key(second.0, &second.1.public_key_z85);
}

/// Waits long enough for a frame that was sent to have been dropped, since
/// nothing signals a drop.
fn grace_for_a_dropped_frame(duration: Duration) {
    std::thread::sleep(duration);
}

fn queue_get_status(fx: &ServerFixture, agent_id: &str) -> u16 {
    fx.client
        .post_json(&format!("/api/agents/{agent_id}/get_status"), &[], "")
        .map_or(0, |reply| reply.status)
}

#[test]
fn given_two_approved_agents_when_the_rogue_key_connects_as_the_victims_routing_id_and_claims_the_victims_id_then_no_metrics_are_stored_for_either()
 {
    // GIVEN a CURVE server with two separately approved agents
    let fx = start(true);
    let (keys_a, keys_b) = (keys(), keys());
    two_agents(&fx, ("agent-victim", &keys_b), ("agent-rogue", &keys_a));

    // WHEN the rogue agent's key connects as the victim's routing id and sends METRICS claiming the victim's id
    let rogue = connect(&fx, &keys_a, "agent-victim");
    rogue.send_cpu("agent-victim", 42.0);
    grace_for_a_dropped_frame(Duration::from_millis(500));

    // THEN no metrics are stored for the victim
    assert_eq!(fx.latest_metric_rows("agent-victim"), 0);
    assert_eq!(fx.latest_metric_rows("agent-rogue"), 0);
}

#[test]
fn given_two_approved_agents_when_the_rogue_claims_the_victims_id_then_the_server_stays_healthy() {
    // GIVEN a CURVE server with two separately approved agents
    let fx = start(true);
    let (keys_a, keys_b) = (keys(), keys());
    two_agents(&fx, ("agent-victim", &keys_b), ("agent-rogue", &keys_a));

    // WHEN the rogue agent's key connects as the victim's routing id and sends METRICS claiming the victim's id
    let rogue = connect(&fx, &keys_a, "agent-victim");
    rogue.send_cpu("agent-victim", 42.0);
    grace_for_a_dropped_frame(Duration::from_millis(500));

    // THEN the server stays healthy
    assert_eq!(fx.error(), None);
    assert!(get_json(&fx.client, "/api/agents").is_some());
}

/// A victim and a rogue whose routing id is the victim's agent_id, both having sent metrics.
fn victim_and_rogue() -> (ServerFixture, AgentPeer, AgentPeer) {
    let fx = start(true);
    let (keys_victim, keys_rogue) = (keys(), keys());
    two_agents(&fx, ("agent-victim", &keys_victim), ("agent-rogue", &keys_rogue));
    let victim = connect(&fx, &keys_victim, "");
    victim.send_cpu("agent-victim", 10.0);
    let rogue = connect(&fx, &keys_rogue, "agent-victim");
    rogue.send_cpu("agent-rogue", 10.0);
    // The victim's route is learned from its first frame; wait until both were handled.
    assert!(eventually(
        || fx.latest_metric_rows("agent-victim") == 1 && fx.latest_metric_rows("agent-rogue") == 1,
        WAIT,
        POLL
    ));
    (fx, victim, rogue)
}

#[test]
fn given_a_rogue_whose_routing_id_is_the_victims_agent_id_when_an_operator_commands_the_victim_then_the_victim_receives_it()
 {
    // GIVEN a CURVE server with a victim agent and a rogue agent whose routing id is the victim's agent_id (issue #141)
    let (fx, victim, _rogue) = victim_and_rogue();

    // WHEN an operator sends a command to the victim
    assert_eq!(queue_get_status(&fx, "agent-victim"), 200);

    // THEN the victim receives it
    let at_victim = victim.receive(WAIT).expect("the victim receives the command");
    assert_eq!(at_victim.frame_type, FrameType::Command as u8);
    assert_eq!(at_victim.agent_id, "agent-victim");
}

#[test]
fn given_a_rogue_whose_routing_id_is_the_victims_agent_id_when_an_operator_commands_the_victim_then_the_rogue_does_not_receive_it()
 {
    // GIVEN a CURVE server with a victim agent and a rogue agent whose routing id is the victim's agent_id (issue #141)
    let (fx, victim, rogue) = victim_and_rogue();

    // WHEN an operator sends a command to the victim
    assert_eq!(queue_get_status(&fx, "agent-victim"), 200);
    assert!(victim.receive(WAIT).is_some());

    // THEN the rogue does not receive it
    assert!(rogue.receive(Duration::from_secs(1)).is_none());
    assert_eq!(fx.error(), None);
}

#[test]
fn given_a_victim_that_has_not_sent_a_frame_and_a_rogue_using_its_id_as_routing_id_when_an_operator_commands_the_victim_then_the_api_refuses_it()
 {
    // GIVEN an approved victim that has not sent a frame and a rogue whose routing id is the victim's agent_id (issue #141)
    let fx = start(true);
    let (keys_victim, keys_rogue) = (keys(), keys());
    two_agents(&fx, ("agent-victim", &keys_victim), ("agent-rogue", &keys_rogue));
    let rogue = connect(&fx, &keys_rogue, "agent-victim");
    rogue.send_cpu("agent-rogue", 10.0);

    // WHEN an operator sends a command to the victim
    // #54: the victim is not connected, so the API refuses the command.
    let status = queue_get_status(&fx, "agent-victim");

    // THEN the API refuses it, and the rogue does not receive it
    assert_eq!(status, 409);
    assert!(rogue.receive(Duration::from_secs(2)).is_none());
    assert_eq!(fx.error(), None);
}

// Reject now applies to pending enrollments only; an approved agent is revoked by deleting it.
#[test]
fn given_an_approved_agent_that_delivered_metrics_when_it_is_deleted_and_sends_again_on_the_same_session_then_the_frame_is_dropped_and_the_agent_does_not_come_back()
 {
    // GIVEN a CURVE server with an approved agent that has already delivered metrics
    let fx = start(true);
    let keys = keys();
    fx.enroll_and_approve_with_key("agent-doomed", &keys.public_key_z85);
    let peer = connect(&fx, &keys, "agent-doomed");
    peer.send_cpu("agent-doomed", 10.0);
    assert!(eventually(|| fx.latest_metric_rows("agent-doomed") == 1, WAIT, POLL));

    // WHEN the agent is deleted and sends another metrics frame on the same session
    let deleted = fx
        .client
        .delete("/api/agents/agent-doomed", &[])
        .expect("the API answers");
    assert_eq!(deleted.status, 200);
    peer.send_cpu("agent-doomed", 20.0);
    grace_for_a_dropped_frame(Duration::from_secs(2));

    // THEN the frame is dropped and the agent does not come back
    let agents = fx.client.get("/api/agents", &[]).expect("the API answers");
    assert!(!agents.text().contains("agent-doomed"));
    assert_eq!(fx.error(), None);
}

/// A server without CURVE keys, a pending agent and a plain peer that uses its id as routing id.
fn pending_agent_without_curve() -> (ServerFixture, AgentPeer) {
    let fx = start(false);
    let keys = keys();
    assert!(fx.enroll_with_key("agent-pending", &keys.public_key_z85));
    // Without CURVE the peer connects to the plain ROUTER.
    let peer = AgentPeer::connect_plain(&fx.runner.config.bind_address, "agent-pending");
    (fx, peer)
}

#[test]
fn given_a_server_without_curve_and_a_pending_agent_when_it_sends_metrics_before_approval_then_the_frames_are_dropped()
{
    // GIVEN a server without CURVE keys and a pending (not yet approved) agent
    let (fx, peer) = pending_agent_without_curve();

    // WHEN the pending agent sends metrics before approval
    peer.send_cpu("agent-pending", 10.0);
    grace_for_a_dropped_frame(Duration::from_secs(1));

    // THEN the frames are dropped: pending agents are not trusted on the data plane
    assert_eq!(fx.latest_metric_rows("agent-pending"), 0);
}

#[test]
fn given_a_dropped_pending_frame_when_the_agent_is_approved_and_sends_metrics_again_then_the_frame_is_processed() {
    // GIVEN a pending agent whose metrics were dropped
    let (fx, peer) = pending_agent_without_curve();
    peer.send_cpu("agent-pending", 10.0);
    grace_for_a_dropped_frame(Duration::from_secs(1));
    assert_eq!(fx.latest_metric_rows("agent-pending"), 0);

    // WHEN the agent is approved and sends metrics again
    assert!(fx.approve_default("agent-pending"));
    peer.send_cpu("agent-pending", 20.0);

    // THEN the frame is processed
    assert!(eventually(|| fx.latest_metric_rows("agent-pending") == 1, WAIT, POLL));
    assert_eq!(fx.error(), None);
}

#[test]
fn given_two_agents_that_delivered_metrics_when_one_stamps_a_frame_with_the_year_2100_then_the_other_agents_history_is_untouched()
 {
    // GIVEN a CURVE server with two approved agents that have both delivered metrics
    let fx = start(true);
    let (keys_a, keys_b) = (keys(), keys());
    two_agents(&fx, ("agent-future", &keys_a), ("agent-stable", &keys_b));
    let peer_a = connect(&fx, &keys_a, "agent-future");
    let peer_b = connect(&fx, &keys_b, "agent-stable");
    peer_a.send_cpu("agent-future", 10.0);
    peer_b.send_cpu("agent-stable", 10.0);
    assert!(eventually(
        || fx.latest_metric_rows("agent-future") == 1 && fx.latest_metric_rows("agent-stable") == 1,
        WAIT,
        POLL
    ));

    // WHEN one agent sends a METRICS frame stamped with a year-2100 timestamp
    // Pre-SEC-07 the retention prune ran on this timestamp, so its cutoff
    // moved to 2070 and deleted every other agent's history.
    peer_a.send_cpu_at("agent-future", 99.0, 4_102_444_800_000);
    grace_for_a_dropped_frame(Duration::from_secs(1));

    // THEN the other agent's history is untouched
    assert_eq!(fx.latest_metric_rows("agent-stable"), 1);
    assert_eq!(fx.latest_metric_rows("agent-future"), 1);
    assert_eq!(fx.error(), None);
}
