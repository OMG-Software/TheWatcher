//! Enrollment hardening tests (SEC-05 / SEC-06). Port of
//! `server_tests/server_enrollment_security_test.cpp`.
//!
//! The enrollment socket is the one deliberately unauthenticated surface:
//! any host that can reach it can send requests. These tests pin the
//! validation, token gate, pending-queue immutability and last_seen rules
//! that keep that surface from being used to flood storage, hijack pending
//! records or suppress dead-agent alerts.

mod support;

use std::time::Duration;

use support::enrollment_client::{enroll, valid_request};
use support::server_fixture::{ServerFixture, ServerFixtureOptions, find_agent, find_pending_agent};
use thewatcher::crypto::{CurveKeyPair, generate_curve_keypair};

/// A running server plus an admin HTTP client.
struct EnrollmentFixture(ServerFixture);

impl std::ops::Deref for EnrollmentFixture {
    type Target = ServerFixture;

    fn deref(&self) -> &ServerFixture {
        &self.0
    }
}

impl EnrollmentFixture {
    fn start() -> Self {
        let mut fixture = ServerFixture::new(&ServerFixtureOptions::default());
        fixture.start_and_login();
        Self(fixture)
    }

    /// A valid request carrying the global tenant's enrollment token.
    fn valid(&self, agent_id: &str, public_key_z85: &str) -> thewatcher::proto::EnrollRequest {
        valid_request(agent_id, public_key_z85, &self.0.runner.enrollment_token())
    }

    /// The agent's `last_seen` from GET /api/agents, or `None` when the
    /// request fails or the agent is not listed.
    fn agent_last_seen(&self, agent_id: &str) -> Option<i64> {
        find_agent(&self.0.client, agent_id).map(|agent| agent["last_seen"].as_i64().unwrap_or(0))
    }

    /// True when GET /api/pending-enrollments lists `agent_id`.
    fn pending_contains(&self, agent_id: &str) -> bool {
        find_pending_agent(&self.0.client, agent_id).is_some()
    }

    fn enroll(&self, request: &thewatcher::proto::EnrollRequest) -> thewatcher::proto::EnrollResponse {
        enroll(&self.0.runner.config.enrollment_address, request).expect("the server answers the enrollment")
    }
}

fn keys() -> CurveKeyPair {
    generate_curve_keypair().expect("generate a key pair")
}

/// The per-agent rate limit is 10 s and the per-source one 1 s. No signal says
/// the window is over, so a test that needs a request to reach the checks
/// behind the limiter waits it out.
fn wait_out_rate_limit(window: Duration) {
    std::thread::sleep(window);
}

const AGENT_WINDOW: Duration = Duration::from_secs(11);
const SOURCE_WINDOW: Duration = Duration::from_millis(1100);

// ── Enrollment validates attacker-controlled fields ──────────────────────────

#[test]
fn given_an_agent_id_with_invalid_characters_when_submitted_then_the_request_is_rejected() {
    // GIVEN a running server with no enrollment token configured
    let fx = EnrollmentFixture::start();

    // WHEN an agent_id with invalid characters is submitted
    let response = fx.enroll(&fx.valid("bad\nagent id", &keys().public_key_z85));

    // THEN the request is rejected
    assert!(!response.approved);
    assert_eq!(response.message, "invalid agent_id");
}

#[test]
fn given_an_agent_id_with_invalid_characters_when_submitted_then_no_record_is_created() {
    // GIVEN a running server with no enrollment token configured
    let fx = EnrollmentFixture::start();

    // WHEN an agent_id with invalid characters is submitted
    fx.enroll(&fx.valid("bad\nagent id", &keys().public_key_z85));

    // THEN no record is created
    assert!(!fx.pending_contains("bad\nagent id"));
}

#[test]
fn given_an_over_long_agent_id_when_submitted_then_the_request_is_rejected() {
    // GIVEN a running server with no enrollment token configured
    let fx = EnrollmentFixture::start();

    // WHEN an over-long agent_id is submitted
    let response = fx.enroll(&fx.valid(&"a".repeat(65), &keys().public_key_z85));

    // THEN the request is rejected
    assert_eq!(response.message, "invalid agent_id");
}

#[test]
fn given_an_over_long_hostname_when_submitted_then_the_request_is_rejected() {
    // GIVEN a running server with no enrollment token configured
    let fx = EnrollmentFixture::start();

    // WHEN an over-long hostname is submitted
    let mut request = fx.valid("hostname-test", &keys().public_key_z85);
    request.hostname = "h".repeat(256);
    let response = fx.enroll(&request);

    // THEN the request is rejected
    assert_eq!(response.message, "invalid hostname");
}

#[test]
fn given_a_validly_formatted_request_when_submitted_then_the_reply_says_pending_approval() {
    // GIVEN a running server with no enrollment token configured
    let fx = EnrollmentFixture::start();

    // WHEN a validly-formatted request is submitted
    let response = fx.enroll(&fx.valid("Agent._-ok1", &keys().public_key_z85));

    // THEN it lands in the pending queue
    assert!(!response.approved);
    assert_eq!(response.message, "pending approval");
}

#[test]
fn given_a_validly_formatted_request_when_submitted_then_the_agent_is_listed_as_pending() {
    // GIVEN a running server with no enrollment token configured
    let fx = EnrollmentFixture::start();

    // WHEN a validly-formatted request is submitted
    fx.enroll(&fx.valid("Agent._-ok1", &keys().public_key_z85));

    // THEN it lands in the pending queue
    assert!(fx.pending_contains("Agent._-ok1"));
}

// ── Every request needs a tenant's enrollment token (ADR-0021) ───────────────

#[test]
fn given_a_running_server_when_a_request_arrives_without_a_token_then_it_is_rejected_and_no_record_is_created() {
    // GIVEN a running server: its global tenant has a token, and no setting turns the check off
    let fx = EnrollmentFixture::start();

    // WHEN a request arrives without a token
    let mut request = fx.valid("tokenless-agent", &keys().public_key_z85);
    request.enrollment_token = String::new();
    let response = fx.enroll(&request);

    // THEN the request is rejected and no record is created
    assert_eq!(response.message, "invalid enrollment token");
    assert!(!fx.pending_contains("tokenless-agent"));
}

#[test]
fn given_a_running_server_when_a_request_arrives_with_the_wrong_token_then_it_is_rejected() {
    // GIVEN a running server
    let fx = EnrollmentFixture::start();

    // WHEN a request arrives with the wrong token
    let mut request = fx.valid("wrong-token-agent", &keys().public_key_z85);
    request.enrollment_token = "not-the-token".to_string();
    let response = fx.enroll(&request);

    // THEN the request is rejected
    assert_eq!(response.message, "invalid enrollment token");
    assert!(!fx.pending_contains("wrong-token-agent"));
}

#[test]
fn given_a_running_server_when_a_request_arrives_with_the_global_tenants_token_then_it_is_accepted_into_the_pending_queue()
 {
    // GIVEN a running server
    let fx = EnrollmentFixture::start();

    // WHEN a request arrives with the global tenant's token
    let response = fx.enroll(&fx.valid("token-agent", &keys().public_key_z85));

    // THEN the request is accepted into the pending queue
    assert_eq!(response.message, "pending approval");
    assert!(fx.pending_contains("token-agent"));
}

// ── A pending record's public key is immutable ───────────────────────────────

/// A running server with a pending agent enrolled under key K1.
fn pending_hijack_target() -> (EnrollmentFixture, CurveKeyPair, CurveKeyPair) {
    let fx = EnrollmentFixture::start();
    let keys1 = keys();
    let keys2 = keys();
    let first = fx.enroll(&fx.valid("hijack-target", &keys1.public_key_z85));
    assert_eq!(first.message, "pending approval");
    (fx, keys1, keys2)
}

#[test]
fn given_a_pending_agent_when_another_enrollment_presents_a_different_key_then_it_is_rejected_with_a_key_mismatch_error()
 {
    // GIVEN a running server with a pending agent enrolled under key K1
    let (fx, _keys1, keys2) = pending_hijack_target();

    // WHEN another enrollment for the same agent_id presents a different key
    // Clear the per-agent rate limit window so the attack enrollment reaches
    // the key check rather than being rate-limited.
    wait_out_rate_limit(AGENT_WINDOW);
    let attack = fx.enroll(&fx.valid("hijack-target", &keys2.public_key_z85));

    // THEN the request is rejected with a key-mismatch error
    assert!(!attack.approved);
    assert!(attack.message.contains("public key mismatch"), "{}", attack.message);
}

#[test]
fn given_a_rejected_key_swap_when_the_original_key_enrolls_again_then_it_still_authenticates_the_pending_record() {
    // GIVEN a pending agent whose record a different key tried to take over
    let (fx, keys1, keys2) = pending_hijack_target();
    wait_out_rate_limit(AGENT_WINDOW);
    fx.enroll(&fx.valid("hijack-target", &keys2.public_key_z85));

    // WHEN the original key enrolls again (after the rate limit window clears again)
    wait_out_rate_limit(AGENT_WINDOW);
    let retry = fx.enroll(&fx.valid("hijack-target", &keys1.public_key_z85));

    // THEN it is accepted, proving the stored key was never overwritten
    assert_eq!(retry.message, "pending approval");
}

// ── Re-enrolling an approved agent does not refresh last_seen ────────────────

#[test]
fn given_an_approved_agent_when_it_re_enrolls_then_the_reply_is_approved_and_last_seen_is_unchanged() {
    // GIVEN a running server with an approved agent
    let fx = EnrollmentFixture::start();
    let agent_keys = keys();
    fx.enroll(&fx.valid("approved-agent", &agent_keys.public_key_z85));
    assert!(fx.approve_default("approved-agent"));
    let before = fx
        .agent_last_seen("approved-agent")
        .expect("the approved agent is listed");

    // WHEN the approved agent re-enrolls
    // Rate limit: same agent_id, so wait out the 10 s window to make this a
    // genuine re-enrollment rather than a rate-limited one.
    wait_out_rate_limit(AGENT_WINDOW);
    let again = fx.enroll(&fx.valid("approved-agent", &agent_keys.public_key_z85));

    // THEN the reply is approved but last_seen is unchanged
    assert!(again.approved);
    assert_eq!(fx.agent_last_seen("approved-agent"), Some(before));
    assert_eq!(fx.error(), None);
}

// ── The per-source rate limit is per address, not per connection ─────────────

#[test]
fn given_an_enrollment_from_one_address_when_another_agent_id_enrolls_from_it_within_a_second_then_it_is_rate_limited()
{
    // GIVEN a running server that has just answered an enrollment from 127.0.0.1
    let fx = EnrollmentFixture::start();
    let first = fx.enroll(&fx.valid("source-first", &keys().public_key_z85));
    assert_eq!(first.message, "pending approval");

    // WHEN another agent id enrolls from the same address on a new connection
    // (a new source port) within the per-source second
    let second = fx.enroll(&fx.valid("source-second", &keys().public_key_z85));

    // THEN it is rate-limited and no record is created for it
    assert_eq!(second.message, "rate limited");
    assert!(!fx.pending_contains("source-second"));

    // AND once the second has passed, it is accepted
    wait_out_rate_limit(SOURCE_WINDOW);
    let later = fx.enroll(&fx.valid("source-second", &keys().public_key_z85));
    assert_eq!(later.message, "pending approval");
}

// ── Only a request that authenticates counts toward the limits (ADR-0021) ────

#[test]
fn given_a_refused_bad_token_request_from_an_address_when_a_real_agent_enrolls_from_it_at_once_then_it_is_not_rate_limited()
 {
    // GIVEN a running server that has just refused a request with a bad token from 127.0.0.1
    let fx = EnrollmentFixture::start();
    let mut junk = fx.valid("junk-sender", &keys().public_key_z85);
    junk.enrollment_token = "not-the-token".to_string();
    assert_eq!(fx.enroll(&junk).message, "invalid enrollment token");

    // WHEN a real agent enrolls with its tenant's token from the same address within the per-source second
    let real = fx.enroll(&fx.valid("real-behind-same-address", &keys().public_key_z85));

    // THEN it is accepted: the refused request did not count toward the per-source limit
    assert_eq!(real.message, "pending approval");
    assert!(fx.pending_contains("real-behind-same-address"));
}

#[test]
fn given_a_refused_bad_token_request_naming_an_agent_id_when_that_agent_enrolls_at_once_then_it_is_not_rate_limited() {
    // GIVEN a running server that has just refused a request with a bad token naming agent "named-victim"
    let fx = EnrollmentFixture::start();
    let mut junk = fx.valid("named-victim", &keys().public_key_z85);
    junk.enrollment_token = "not-the-token".to_string();
    assert_eq!(fx.enroll(&junk).message, "invalid enrollment token");

    // WHEN that agent enrolls with its tenant's token within the per-agent ten seconds (after the per-source second)
    wait_out_rate_limit(SOURCE_WINDOW);
    let real = fx.enroll(&fx.valid("named-victim", &keys().public_key_z85));

    // THEN it is accepted: the refused request did not count toward the agent's limit
    assert_eq!(real.message, "pending approval");
    assert!(fx.pending_contains("named-victim"));
}

// ── Enrollment refuses a public key that another agent already holds ─────────

#[test]
fn given_a_pending_agent_when_a_different_agent_id_enrolls_with_the_same_key_then_it_is_rejected_and_no_record_is_created_for_it()
 {
    // GIVEN a running server with a pending agent enrolled under key K
    let fx = EnrollmentFixture::start();
    let shared = keys();
    let first = fx.enroll(&fx.valid("key-owner", &shared.public_key_z85));
    assert_eq!(first.message, "pending approval");

    // WHEN a different agent_id enrolls with the same key
    // Clear the 1 s per-source rate limit so the request reaches the key check.
    wait_out_rate_limit(SOURCE_WINDOW);
    let copy = fx.enroll(&fx.valid("key-copier", &shared.public_key_z85));

    // THEN the request is rejected and no record is created for it
    assert!(!copy.approved);
    assert!(copy.message.contains("public key already enrolled"), "{}", copy.message);
    assert!(!fx.pending_contains("key-copier"));
    assert!(fx.pending_contains("key-owner"));
}

// ── An approved agent that re-enrolls with a different key is told so (#155) ─

/// A running server with an approved agent holding key K1, after the
/// per-agent_id rate limit has cleared.
fn approved_rotating_agent() -> (EnrollmentFixture, CurveKeyPair, CurveKeyPair) {
    let fx = EnrollmentFixture::start();
    let k1 = keys();
    let k2 = keys();
    fx.enroll(&fx.valid("rotating-agent", &k1.public_key_z85));
    assert!(fx.approve_default("rotating-agent"));
    // Clear the per-agent_id rate limit so the request reaches the key check.
    wait_out_rate_limit(AGENT_WINDOW);
    (fx, k1, k2)
}

#[test]
fn given_an_approved_agent_when_it_enrolls_again_with_a_new_key_then_the_reply_is_an_explicit_refusal_not_an_approval()
{
    // GIVEN a running server with an approved agent holding key K1
    let (fx, _k1, k2) = approved_rotating_agent();

    // WHEN the agent enrolls again with a new key K2
    let reply = fx.enroll(&fx.valid("rotating-agent", &k2.public_key_z85));

    // THEN the reply is an explicit refusal, not an approval
    assert!(!reply.approved);
    assert!(reply.message.contains("public key mismatch"), "{}", reply.message);
    assert!(reply.server_public_key_z85.is_empty());
}

#[test]
fn given_an_approved_agent_when_it_enrolls_again_with_a_new_key_then_no_pending_request_appears() {
    // GIVEN a running server with an approved agent holding key K1
    let (fx, _k1, k2) = approved_rotating_agent();

    // WHEN the agent enrolls again with a new key K2
    fx.enroll(&fx.valid("rotating-agent", &k2.public_key_z85));

    // THEN the record keeps its key and no pending request appears
    assert!(!fx.pending_contains("rotating-agent"));
    assert_eq!(fx.error(), None);
}

#[test]
fn given_an_approved_agent_when_it_enrolls_again_with_the_same_key_then_it_is_still_told_it_is_approved() {
    // GIVEN a running server with an approved agent holding key K1
    let (fx, k1, _k2) = approved_rotating_agent();

    // WHEN the agent enrolls again with the same key K1
    let reply = fx.enroll(&fx.valid("rotating-agent", &k1.public_key_z85));

    // THEN it is still told it is approved
    assert!(reply.approved);
}

#[test]
fn given_an_approved_agent_when_an_administrator_deletes_it_and_it_enrolls_with_k2_then_the_new_key_waits_for_approval_as_a_fresh_pending_agent()
 {
    // GIVEN a running server with an approved agent holding key K1
    let (fx, _k1, k2) = approved_rotating_agent();

    // WHEN an administrator deletes the agent and it enrolls with K2
    let deleted = fx
        .client
        .delete("/api/agents/rotating-agent", &[])
        .expect("the API answers the delete");
    assert_eq!(deleted.status, 200);
    let reply = fx.enroll(&fx.valid("rotating-agent", &k2.public_key_z85));

    // THEN the new key waits for approval as a fresh pending agent
    assert!(!reply.approved);
    assert_eq!(reply.message, "pending approval");
    assert!(fx.pending_contains("rotating-agent"));
}
