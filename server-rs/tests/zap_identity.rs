//! The ZAP handler's key -> agent_id identity binding (SEC-04), the session
//! identity format and a real CURVE handshake (port of
//! `server_tests/zap_identity_test.cpp`).
//!
//! The ZAP reply's user_id is what libzmq stamps onto every message from a
//! CURVE peer as the "User-Id" metadata property; the server uses it as the
//! authoritative identity when validating frame.agent_id.

use thewatcher::crypto::{CurveKeyPair, generate_curve_keypair};
use thewatcher_server::zap::{ZapHandler, make_session_identity, parse_session_identity};

const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn handler() -> (zmq::Context, ZapHandler) {
    let ctx = zmq::Context::new();
    let zap = ZapHandler::new(&ctx).expect("bind the ZAP endpoint");
    (ctx, zap)
}

#[test]
fn given_a_key_added_with_its_agent_id_when_looked_up_then_the_binding_is_visible() {
    // GIVEN a freshly constructed ZapHandler
    let (_ctx, zap) = handler();

    // WHEN a key is added with its agent_id
    zap.add_key(KEY_A, "agent-alpha");

    // THEN the binding is visible and has_key reports the key
    assert!(zap.has_key(KEY_A));
    assert_eq!(zap.user_id_for_key(KEY_A), Some("agent-alpha".to_string()));
    assert!(zap.generation_for_key(KEY_A).is_some());
}

#[test]
fn given_a_bound_key_when_re_added_under_a_different_agent_id_then_the_latest_binding_wins() {
    // GIVEN a key bound to agent-alpha
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");

    // WHEN the same key is re-added under a different agent_id
    zap.add_key(KEY_A, "agent-beta");

    // THEN the latest binding wins
    assert_eq!(zap.user_id_for_key(KEY_A), Some("agent-beta".to_string()));
}

#[test]
fn given_a_bound_key_when_re_added_under_the_same_agent_id_then_the_generation_is_unchanged() {
    // GIVEN a key bound to agent-alpha
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");
    let before = zap.generation_for_key(KEY_A);

    // WHEN the same key is re-added under the same agent_id
    zap.add_key(KEY_A, "agent-alpha");

    // THEN the generation is unchanged, so a live session stays valid
    assert!(before.is_some());
    assert_eq!(zap.generation_for_key(KEY_A), before);
}

#[test]
fn given_a_bound_key_when_removed_and_approved_again_then_it_gets_a_new_generation() {
    // GIVEN a key bound to agent-alpha
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");
    let before = zap.generation_for_key(KEY_A);

    // WHEN the key is removed and approved again for the same agent_id
    zap.remove_key(KEY_A);
    zap.add_key(KEY_A, "agent-alpha");

    // THEN the key gets a new generation, so sessions from before the removal no longer match
    assert!(before.is_some());
    assert!(zap.generation_for_key(KEY_A).is_some());
    assert_ne!(zap.generation_for_key(KEY_A), before);
}

#[test]
fn given_a_key_bound_to_one_agent_when_it_is_removed_for_another_then_it_stays_bound() {
    // GIVEN a key bound to agent-alpha
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");

    // WHEN it is removed as the key of agent-beta, a record that shares it
    let removed = zap.remove_key_bound_to(KEY_A, "agent-beta");

    // THEN nothing is removed: agent-alpha keeps its key
    assert!(!removed);
    assert_eq!(zap.user_id_for_key(KEY_A), Some("agent-alpha".to_string()));
}

#[test]
fn given_a_key_bound_to_an_agent_when_it_is_removed_for_that_agent_then_it_is_gone() {
    // GIVEN a key bound to agent-alpha
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");

    // WHEN it is removed as agent-alpha's key
    let removed = zap.remove_key_bound_to(KEY_A, "agent-alpha");

    // THEN it is removed
    assert!(removed);
    assert!(!zap.has_key(KEY_A));
}

#[test]
fn given_a_key_bound_to_an_agent_when_it_is_held_for_that_agent_then_it_is_no_longer_accepted() {
    // GIVEN a key bound to agent-alpha
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");

    // WHEN it is held as agent-alpha's key, as a suspension of its tenant does
    let held = zap.hold_key_bound_to(KEY_A, "agent-alpha");

    // THEN it was held, and nothing accepts it: no identity and no current generation
    assert!(held);
    assert!(!zap.has_key(KEY_A));
    assert_eq!(zap.user_id_for_key(KEY_A), None);
    assert_eq!(zap.generation_for_key(KEY_A), None);
}

#[test]
fn given_a_key_bound_to_one_agent_when_it_is_held_for_another_then_it_stays_accepted() {
    // GIVEN a key bound to agent-alpha
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");
    let before = zap.generation_for_key(KEY_A);

    // WHEN it is held as the key of agent-beta, a record that shares it
    let held = zap.hold_key_bound_to(KEY_A, "agent-beta");

    // THEN nothing is held: agent-alpha keeps its key and its generation
    assert!(!held);
    assert_eq!(zap.user_id_for_key(KEY_A), Some("agent-alpha".to_string()));
    assert_eq!(zap.generation_for_key(KEY_A), before);
}

#[test]
fn given_a_held_key_when_its_agent_is_bound_again_then_it_gets_back_the_generation_it_had() {
    // GIVEN a key bound to agent-alpha, then held
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");
    let before = zap.generation_for_key(KEY_A);
    assert!(zap.hold_key_bound_to(KEY_A, "agent-alpha"));

    // WHEN agent-alpha is bound to it again, as a resume of its tenant does
    zap.add_key(KEY_A, "agent-alpha");

    // THEN it is accepted with the generation it had, so a session opened before the hold is current again
    assert!(before.is_some());
    assert_eq!(zap.user_id_for_key(KEY_A), Some("agent-alpha".to_string()));
    assert_eq!(zap.generation_for_key(KEY_A), before);
}

#[test]
fn given_a_held_key_when_its_agent_is_deleted_and_approved_again_then_it_gets_a_new_generation() {
    // GIVEN a key bound to agent-alpha, then held
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");
    let before = zap.generation_for_key(KEY_A);
    assert!(zap.hold_key_bound_to(KEY_A, "agent-alpha"));

    // WHEN agent-alpha is deleted, which removes its key, and is approved again with it
    let removed = zap.remove_key_bound_to(KEY_A, "agent-alpha");
    zap.add_key(KEY_A, "agent-alpha");

    // THEN the held key was removed, and the new approval has a new generation (#183)
    assert!(removed);
    assert!(before.is_some());
    assert!(zap.generation_for_key(KEY_A).is_some());
    assert_ne!(zap.generation_for_key(KEY_A), before);
}

#[test]
fn given_a_bound_key_when_removed_then_the_binding_disappears() {
    // GIVEN a key bound to agent-alpha
    let (_ctx, zap) = handler();
    zap.add_key(KEY_A, "agent-alpha");

    // WHEN the key is removed
    zap.remove_key(KEY_A);

    // THEN the binding disappears and has_key reports false
    assert!(!zap.has_key(KEY_A));
    assert_eq!(zap.user_id_for_key(KEY_A), None);
}

#[test]
fn given_a_key_added_without_an_agent_id_when_looked_up_then_no_identity_is_bound() {
    // GIVEN a freshly constructed ZapHandler
    let (_ctx, zap) = handler();
    let key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    // WHEN a key is added without an agent_id
    zap.add_key(key, "");

    // THEN has_key reports the key but no identity is bound
    assert!(zap.has_key(key));
    assert_eq!(zap.user_id_for_key(key), None);
}

#[test]
fn given_an_unknown_key_when_looked_up_then_no_identity_is_bound() {
    // GIVEN a freshly constructed ZapHandler
    let (_ctx, zap) = handler();

    // WHEN an unknown key is looked up
    // THEN no identity is bound
    assert_eq!(zap.user_id_for_key("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"), None);
}

#[test]
fn given_an_agent_id_generation_and_key_when_an_identity_is_made_and_parsed_then_all_three_parts_round_trip() {
    // GIVEN an agent_id, a generation and a key
    // WHEN an identity is made and parsed back
    let parsed = parse_session_identity(&make_session_identity("agent-alpha", 7, KEY_A)).unwrap();

    // THEN all three parts round-trip
    assert_eq!(parsed.agent_id, "agent-alpha");
    assert_eq!(parsed.generation, 7);
    assert_eq!(parsed.key_z85, KEY_A);
}

#[test]
fn given_a_z85_key_with_colons_when_an_identity_is_made_and_parsed_then_the_whole_key_round_trips() {
    // GIVEN the Z85 key contains colons, which are part of the Z85 alphabet
    let colon_key = ":::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:::::";

    // WHEN an identity is made and parsed back
    let parsed = parse_session_identity(&make_session_identity("agent-alpha", 12, colon_key)).unwrap();

    // THEN the agent_id, generation and the whole key still round-trip
    assert_eq!(parsed.agent_id, "agent-alpha");
    assert_eq!(parsed.generation, 12);
    assert_eq!(parsed.key_z85, colon_key);
}

#[test]
fn given_a_user_id_without_agent_generation_key_or_a_numeric_generation_when_parsed_then_it_does_not_parse() {
    // GIVEN user_ids with no agent_id, no generation, no key or a non-numeric generation
    // WHEN they are parsed
    // THEN none parses
    assert!(parse_session_identity("").is_none());
    assert!(parse_session_identity("agent-alpha").is_none());
    assert!(parse_session_identity(&format!("agent-alpha:{KEY_A}")).is_none());
    assert!(parse_session_identity(&format!(":1:{KEY_A}")).is_none());
    assert!(parse_session_identity("agent-alpha:1:").is_none());
    assert!(parse_session_identity(&format!("agent-alpha:x:{KEY_A}")).is_none());
    assert!(parse_session_identity(&format!("agent-alpha::{KEY_A}")).is_none());
}

/// A CURVE ROUTER served by a ZapHandler with one approved agent key.
struct CurveWorld {
    ctx: zmq::Context,
    zap: ZapHandler,
    router: zmq::Socket,
    endpoint: String,
    server_keys: CurveKeyPair,
    agent_keys: CurveKeyPair,
    stranger_keys: CurveKeyPair,
}

impl CurveWorld {
    fn new() -> Self {
        let server_keys = generate_curve_keypair().unwrap();
        let agent_keys = generate_curve_keypair().unwrap();
        let stranger_keys = generate_curve_keypair().unwrap();

        // The handler binds its inproc endpoint in new(), so a handshake that
        // starts right away is authenticated (the C++ had to sleep here).
        let (ctx, zap) = handler();
        zap.add_key(&agent_keys.public_key_z85, "agent-alpha");

        let router = ctx.socket(zmq::ROUTER).unwrap();
        router.set_linger(0).unwrap();
        router.set_rcvtimeo(3000).unwrap();
        router.set_curve_server(true).unwrap();
        let secret = zmq::z85_decode(&server_keys.secret_key_z85).unwrap();
        router.set_curve_secretkey(&secret).unwrap();
        router.bind("tcp://127.0.0.1:*").unwrap();
        let endpoint = router.get_last_endpoint().unwrap().unwrap();
        Self {
            ctx,
            zap,
            router,
            endpoint,
            server_keys,
            agent_keys,
            stranger_keys,
        }
    }

    fn connect_dealer(&self, keys: &CurveKeyPair) -> zmq::Socket {
        let dealer = self.ctx.socket(zmq::DEALER).unwrap();
        dealer.set_linger(0).unwrap();
        dealer
            .set_curve_serverkey(&zmq::z85_decode(&self.server_keys.public_key_z85).unwrap())
            .unwrap();
        dealer
            .set_curve_publickey(&zmq::z85_decode(&keys.public_key_z85).unwrap())
            .unwrap();
        dealer
            .set_curve_secretkey(&zmq::z85_decode(&keys.secret_key_z85).unwrap())
            .unwrap();
        dealer.connect(&self.endpoint).unwrap();
        dealer.send("hi", 0).unwrap();
        dealer
    }
}

#[test]
fn given_an_approved_agent_when_it_connects_and_sends_a_message_then_the_message_carries_the_session_identity() {
    // GIVEN a CURVE ROUTER served by a ZapHandler with one approved agent key
    let world = CurveWorld::new();

    // WHEN the approved agent connects and sends a message
    let _dealer = world.connect_dealer(&world.agent_keys);
    let mut identity = world.router.recv_msg(0).expect("the routing identity frame");
    let _payload = world.router.recv_msg(0).expect("the payload frame");

    // THEN the message carries User-Id agent_id:generation:key
    let generation = world.zap.generation_for_key(&world.agent_keys.public_key_z85).unwrap();
    assert_eq!(
        identity.gets("User-Id").map(str::to_string),
        Some(make_session_identity(
            "agent-alpha",
            generation,
            &world.agent_keys.public_key_z85
        ))
    );
}

#[test]
fn given_a_peer_with_an_unapproved_key_when_it_connects_then_nothing_is_delivered() {
    // GIVEN a CURVE ROUTER served by a ZapHandler with one approved agent key
    let world = CurveWorld::new();

    // WHEN a peer with an unapproved key connects
    let _dealer = world.connect_dealer(&world.stranger_keys);

    // THEN nothing is delivered
    assert!(world.router.recv_msg(0).is_err());
}

#[test]
fn given_an_approved_key_held_before_a_new_peer_connects_when_it_connects_then_the_handshake_is_refused() {
    // GIVEN a CURVE ROUTER served by a ZapHandler with one approved agent key
    let world = CurveWorld::new();

    // WHEN the key is held, as a suspension of the agent's tenant does, before a new peer connects with it
    assert!(
        world
            .zap
            .hold_key_bound_to(&world.agent_keys.public_key_z85, "agent-alpha")
    );
    let _dealer = world.connect_dealer(&world.agent_keys);

    // THEN the handshake is refused
    assert!(world.router.recv_msg(0).is_err());
}

#[test]
fn given_an_approved_key_removed_before_a_new_peer_connects_when_it_connects_then_the_handshake_is_refused() {
    // GIVEN a CURVE ROUTER served by a ZapHandler with one approved agent key
    let world = CurveWorld::new();

    // WHEN the approved key is removed before a new peer connects
    world.zap.remove_key(&world.agent_keys.public_key_z85);
    let _dealer = world.connect_dealer(&world.agent_keys);

    // THEN the handshake is refused
    assert!(world.router.recv_msg(0).is_err());
}
