//! Fail-closed enrollment (SEC-08, issue #148; port of
//! `agent_tests/enrollment_security_test.cpp`).
//!
//! The enrollment reply arrives on the unauthenticated, unencrypted REP
//! socket. An on-path attacker can answer "approved" with its own key, or with
//! no key at all. The agent must refuse anything that contradicts a configured
//! pin and must never silently connect the data plane without CURVE unless the
//! operator explicitly opted in.

mod support;

use std::time::Duration;

use support::*;
use thewatcher::config::AgentConfig;
use thewatcher::crypto::{generate_curve_keypair, server_public_key_fingerprint};
use thewatcher::proto::{EnrollResponse, pack};
use thewatcher::stop::StopSource;
use thewatcher_agent::enrollment::{EnrollOutcome, EnrollTimings, enroll};

/// One enrollment attempt, returning the error text or an empty string.
fn enroll_error(config: &mut AgentConfig) -> String {
    let timings = EnrollTimings {
        poll_interval: Duration::ZERO,
        recv_timeout: Duration::from_millis(500),
    };
    match enroll(config, &zmq::Context::new(), &StopSource::new().token(), &timings) {
        Ok(EnrollOutcome::Approved) => String::new(),
        Ok(EnrollOutcome::Stopped) => "stopped".to_string(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn given_a_configured_server_key_when_the_approval_has_another_key_then_the_pin_rejects_it() {
    // GIVEN a configured server key without a fingerprint pin, and a rogue server presenting its own key
    let configured = generate_curve_keypair().expect("configured keys");
    let attacker = generate_curve_keypair().expect("attacker keys");
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-sec-key-pin", server.endpoint());
    config.server_public_key = configured.public_key_z85.clone();
    server.reply_once(&config.agent_id, true, &attacker.public_key_z85);

    // WHEN enrollment receives approval carrying a different server key
    let error = enroll_error(&mut config);

    // THEN the configured key pin rejects the reply and stays as it was
    assert_eq!(error, "Enrollment server key does not match configured key");
    assert_eq!(config.server_public_key, configured.public_key_z85);
}

#[test]
fn given_a_pinned_fingerprint_when_the_approval_has_the_same_key_but_another_pin_then_it_is_rejected() {
    // GIVEN a config with the right key but a stale fingerprint pin
    let keys = generate_curve_keypair().expect("server keys");
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-sec-fingerprint-pin", server.endpoint());
    config.server_public_key = keys.public_key_z85.clone();
    config.server_public_key_fingerprint = "00".repeat(32);
    server.reply_once(&config.agent_id, true, &keys.public_key_z85);

    // WHEN enrollment receives an approval whose fingerprint differs from the pin
    let error = enroll_error(&mut config);

    // THEN it fails on the fingerprint pin and keeps the old pin
    assert_eq!(error, "Pinned server fingerprint mismatch");
    assert_eq!(config.server_public_key_fingerprint, "00".repeat(32));
}

#[test]
fn given_a_reply_whose_fingerprint_is_not_the_keys_when_enrolling_then_it_is_rejected() {
    // GIVEN a rogue server whose reply pairs a valid key with someone else's fingerprint
    let keys = generate_curve_keypair().expect("server keys");
    let other = generate_curve_keypair().expect("other keys");
    let mut config = agent_config("enroll-sec-bad-fingerprint", "");
    let response = EnrollResponse {
        approved: true,
        message: "approved".to_string(),
        server_public_key_z85: keys.public_key_z85.clone(),
        server_public_key_fingerprint: server_public_key_fingerprint(&other.public_key_z85),
    };
    let server = ScriptedEnrollServer::new(
        vec![response_frame_bytes(&config.agent_id, pack(&response))],
        &config.agent_id,
        None,
    );
    config.enrollment_address = server.endpoint().to_string();

    // WHEN the agent enrolls
    let error = enroll_error(&mut config);

    // THEN the mismatch is a hard error and nothing is stored
    assert_eq!(error, "Enrollment server key fingerprint does not match public key");
    assert!(config.server_public_key.is_empty());
}

#[test]
fn given_no_server_key_and_no_opt_in_when_the_approval_is_keyless_then_enrollment_fails_closed() {
    // GIVEN a config with no server key and no insecure opt-in, and a rogue server approving without a key
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-sec-no-key", server.endpoint());
    server.reply_once(&config.agent_id, true, "");

    // WHEN enrollment receives approval without a server key pin
    let error = enroll_error(&mut config);

    // THEN it fails instead of connecting without CURVE
    assert_eq!(error, "Approved enrollment response missing server key pin");
}

#[test]
fn given_allow_insecure_when_the_approval_is_keyless_then_enrollment_completes_without_a_key() {
    // GIVEN an explicit ALLOW_INSECURE opt-in and no server key
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-sec-insecure", server.endpoint());
    config.allow_insecure = true;
    server.reply_once(&config.agent_id, true, "");

    // WHEN enrollment receives approval without a server key pin
    let error = enroll_error(&mut config);
    server.join();

    // THEN it completes and no key is learned
    assert_eq!(error, "");
    assert!(config.server_public_key.is_empty());
}

#[test]
fn given_only_the_cli_opt_in_when_the_approval_is_keyless_then_it_completes_and_the_opt_in_is_not_persisted() {
    // GIVEN allow_insecure_cli set, allow_insecure unset and no server key
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-sec-insecure-cli", server.endpoint());
    config.allow_insecure_cli = true;
    server.reply_once(&config.agent_id, true, "");

    // WHEN enrollment receives approval without a server key pin
    let error = enroll_error(&mut config);
    server.join();

    // THEN enrollment completes without turning the process-local opt-in into the saved one
    assert_eq!(error, "");
    assert!(config.server_public_key.is_empty());
    assert!(!config.allow_insecure);
}

#[test]
fn given_no_key_yet_when_the_approval_presents_a_consistent_key_then_it_is_learned_for_the_data_plane() {
    // GIVEN a config with no key and a server that presents its key
    let server_keys = generate_curve_keypair().expect("server keys");
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-sec-learn", server.endpoint());
    server.reply_once(&config.agent_id, true, &server_keys.public_key_z85);

    // WHEN enrollment receives approval with a consistent key and fingerprint
    let error = enroll_error(&mut config);
    server.join();

    // THEN the key and fingerprint are learned
    assert_eq!(error, "");
    assert_eq!(config.server_public_key, server_keys.public_key_z85);
    assert_eq!(
        config.server_public_key_fingerprint,
        server_public_key_fingerprint(&server_keys.public_key_z85)
    );
}

#[test]
fn given_a_server_key_override_when_enrolling_then_the_new_key_is_accepted_and_the_files_old_pin_is_kept_for_saving() {
    // GIVEN a config pinned to an old key and fingerprint, and a server with a new key
    let old = generate_curve_keypair().expect("old keys");
    let new = generate_curve_keypair().expect("new keys");
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-sec-override", server.endpoint());
    config.server_public_key = old.public_key_z85.clone();
    config.server_public_key_fingerprint = server_public_key_fingerprint(&old.public_key_z85);
    server.reply_once(&config.agent_id, true, &new.public_key_z85);

    // WHEN the agent runs with --server-key set to the new key and enrolls
    config.apply_cli_overrides("", "", &new.public_key_z85);
    let error = enroll_error(&mut config);
    server.join();

    // THEN enrollment succeeds and learns the new key's fingerprint
    assert_eq!(error, "");
    assert_eq!(config.server_public_key, new.public_key_z85);
    assert_eq!(
        config.server_public_key_fingerprint,
        server_public_key_fingerprint(&new.public_key_z85)
    );
    // AND the file's old pin is what would be saved
    assert_eq!(
        config.file_server_public_key.as_deref(),
        Some(old.public_key_z85.as_str())
    );
    assert_eq!(
        config.file_server_public_key_fingerprint.as_deref(),
        Some(server_public_key_fingerprint(&old.public_key_z85).as_str())
    );
}

#[test]
fn given_a_server_key_that_is_not_a_valid_curve_key_when_enrolling_then_nothing_from_the_reply_is_stored() {
    // GIVEN keys an attacker controls the text of (issue #148)
    let valid_key = generate_curve_keypair().expect("keys").public_key_z85;
    let bad_keys = [
        (
            "a key followed by injected config lines",
            format!("{valid_key}\nSERVER_ADDRESS=tcp://attacker:5555\nALLOW_INSECURE=1"),
        ),
        ("a key that is too short", valid_key[..39].to_string()),
        ("a key that is too long", format!("{valid_key}a")),
        ("a key outside the Z85 alphabet", "\"".repeat(40)),
        ("a key whose groups overflow 32 bits", "#".repeat(40)),
    ];

    for (description, key) in bad_keys {
        // WHEN the approved reply carries it
        let mut server = EnrollReplyServer::new();
        let mut config = agent_config("enroll-sec-bad-key", server.endpoint());
        server.reply_once(&config.agent_id, true, &key);
        let error = enroll_error(&mut config);

        // THEN enrollment fails and nothing from the reply is stored
        assert_eq!(
            error, "Enrollment server key is not a valid CURVE public key",
            "{description}"
        );
        assert!(config.server_public_key.is_empty(), "{description}");
        assert!(config.server_public_key_fingerprint.is_empty(), "{description}");
    }
}
