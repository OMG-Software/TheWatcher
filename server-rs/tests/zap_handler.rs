//! The ZAP handler's key set and its handling of malformed requests (port of
//! `server_tests/zap_handler_test.cpp`).

use thewatcher_server::zap::ZapHandler;

fn handler() -> (zmq::Context, ZapHandler) {
    let ctx = zmq::Context::new();
    let zap = ZapHandler::new(&ctx).expect("bind the ZAP endpoint");
    (ctx, zap)
}

#[test]
fn given_a_new_handler_when_has_key_is_called_for_a_key_never_added_then_it_returns_false() {
    // GIVEN a ZMQ context and a freshly constructed ZapHandler
    let (_ctx, zap) = handler();

    // WHEN has_key is called for a key that was never added
    let result = zap.has_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

    // THEN it returns false
    assert!(!result);
}

#[test]
fn given_a_handler_with_no_keys_when_a_key_is_added_then_has_key_returns_true_for_it() {
    // GIVEN a ZapHandler with no keys
    let (_ctx, zap) = handler();

    // WHEN a key is added
    let key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    zap.add_key(key, "");

    // THEN has_key returns true for that key
    assert!(zap.has_key(key));
}

#[test]
fn given_a_handler_with_one_key_when_it_is_removed_then_has_key_returns_false() {
    // GIVEN a ZapHandler with one key in its set
    let (_ctx, zap) = handler();
    let key = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
    zap.add_key(key, "");

    // WHEN remove_key is called for that key
    zap.remove_key(key);

    // THEN has_key returns false
    assert!(!zap.has_key(key));
}

#[test]
fn given_two_added_keys_when_both_are_looked_up_then_both_are_present() {
    // GIVEN a ZapHandler
    let (_ctx, zap) = handler();

    // WHEN two distinct keys are added
    let k1 = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
    let k2 = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE";
    zap.add_key(k1, "");
    zap.add_key(k2, "");

    // THEN both keys are independently present
    assert!(zap.has_key(k1));
    assert!(zap.has_key(k2));
}

#[test]
fn given_two_added_keys_when_only_the_first_is_removed_then_the_second_remains() {
    // GIVEN a ZapHandler with two keys
    let (_ctx, zap) = handler();
    let k1 = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
    let k2 = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE";
    zap.add_key(k1, "");
    zap.add_key(k2, "");

    // WHEN only the first key is removed
    zap.remove_key(k1);

    // THEN the first key is absent but the second remains
    assert!(!zap.has_key(k1));
    assert!(zap.has_key(k2));
}

#[test]
fn given_a_handler_with_no_keys_when_an_absent_key_is_removed_then_it_is_harmless() {
    // GIVEN a ZapHandler with no keys
    let (_ctx, zap) = handler();
    let key = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";

    // WHEN remove_key is called for an absent key
    zap.remove_key(key);

    // THEN no panic happened and has_key still returns false
    assert!(!zap.has_key(key));
}

#[test]
fn given_a_key_added_twice_when_removed_once_then_it_is_absent_because_the_set_has_no_reference_counting() {
    // GIVEN a ZapHandler
    let (_ctx, zap) = handler();
    let key = "GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG";

    // WHEN the key is added twice and removed once
    zap.add_key(key, "");
    zap.add_key(key, "");
    zap.remove_key(key);

    // THEN has_key returns false
    assert!(!zap.has_key(key));
}

#[test]
fn given_a_running_handler_when_a_single_frame_request_arrives_then_it_answers_400_with_an_empty_request_id() {
    // GIVEN a running ZapHandler and a client connected to the ZAP endpoint
    let (ctx, _zap) = handler();
    let client = ctx.socket(zmq::REQ).unwrap();
    client.set_rcvtimeo(2000).unwrap();
    client.set_linger(0).unwrap();
    client.connect("inproc://zeromq.zap.01").unwrap();

    // WHEN a single-frame request without a request_id is sent
    client.send("1.0", 0).unwrap();
    let mut reply: Vec<Vec<u8>> = Vec::new();
    while let Ok(part) = client.recv_bytes(0) {
        reply.push(part);
        if !client.get_rcvmore().unwrap_or(false) {
            break;
        }
    }

    // THEN the handler answers with a 400 and an empty request id
    assert_eq!(reply.len(), 6);
    assert_eq!(reply[0], b"1.0");
    assert!(reply[1].is_empty());
    assert_eq!(reply[2], b"400");
}

#[test]
fn given_a_handler_when_a_second_one_binds_the_same_context_then_the_bind_fails_instead_of_panicking() {
    // GIVEN a handler that holds the ZAP endpoint of its context
    let (ctx, _zap) = handler();

    // WHEN another handler is created in that context
    let second = ZapHandler::new(&ctx);

    // THEN it is an error
    assert!(second.is_err());
}

#[test]
fn given_a_handler_when_it_is_stopped_twice_then_the_second_stop_is_harmless() {
    // GIVEN a running handler
    let (_ctx, zap) = handler();

    // WHEN it is stopped twice
    zap.stop();
    zap.stop();

    // THEN the key set still answers
    assert!(!zap.has_key("HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH"));
}
