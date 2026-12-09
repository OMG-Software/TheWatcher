//! The libzmq the agent links (common-rs/vendor/zmq-sys) must support CURVE:
//! the server only accepts CURVE-encrypted agents. These tests fail if the
//! build ever falls back to a libzmq without libsodium.

use std::time::Duration;

use thewatcher::crypto::{CurveKeyPair, generate_curve_keypair, z85_decode};

fn raw(z85: &str) -> [u8; 32] {
    z85_decode(z85).expect("generated keys are valid z85")
}

/// A ROUTER bound as a CURVE server on an OS-chosen loopback port, and its endpoint.
fn curve_router(ctx: &zmq::Context, server: &CurveKeyPair) -> (zmq::Socket, String) {
    let router = ctx.socket(zmq::ROUTER).expect("router");
    router.set_curve_server(true).expect("curve server");
    router
        .set_curve_secretkey(&raw(&server.secret_key_z85))
        .expect("server secret key");
    router.set_linger(0).expect("linger");
    router.bind("tcp://127.0.0.1:*").expect("bind");
    let endpoint = router
        .get_last_endpoint()
        .expect("last endpoint")
        .expect("endpoint is UTF-8");
    (router, endpoint)
}

/// A DEALER configured as a CURVE client of `server_public`.
fn curve_dealer(ctx: &zmq::Context, client: &CurveKeyPair, server_public: &str) -> zmq::Socket {
    let dealer = ctx.socket(zmq::DEALER).expect("dealer");
    dealer.set_curve_serverkey(&raw(server_public)).expect("server key");
    dealer
        .set_curve_publickey(&raw(&client.public_key_z85))
        .expect("client public key");
    dealer
        .set_curve_secretkey(&raw(&client.secret_key_z85))
        .expect("client secret key");
    dealer.set_linger(0).expect("linger");
    dealer
}

#[test]
fn given_the_linked_libzmq_when_asked_for_curve_then_it_has_it() {
    // GIVEN the libzmq this crate links
    // WHEN it is asked whether the CURVE mechanism was compiled in
    let curve = zmq::has("curve");
    // THEN it was
    assert_eq!(curve, Some(true), "libzmq was built without CURVE (libsodium missing?)");
}

#[test]
fn given_a_curve_server_when_a_client_has_its_key_then_a_message_gets_through() {
    // GIVEN a CURVE ROUTER and a DEALER that knows the server's public key
    let ctx = zmq::Context::new();
    let server = generate_curve_keypair().expect("server keys");
    let client = generate_curve_keypair().expect("client keys");
    let (router, endpoint) = curve_router(&ctx, &server);
    let dealer = curve_dealer(&ctx, &client, &server.public_key_z85);
    router.set_rcvtimeo(5_000).expect("receive timeout");
    dealer.connect(&endpoint).expect("connect");

    // WHEN the client sends a message
    dealer.send("hello", 0).expect("send");

    // THEN the server receives it, from the client's routing id
    let parts = router.recv_multipart(0).expect("the encrypted message arrives");
    assert_eq!(parts.last().map(Vec::as_slice), Some(&b"hello"[..]));
}

#[test]
fn given_a_curve_server_when_a_client_pins_the_wrong_key_then_nothing_gets_through() {
    // GIVEN a CURVE ROUTER and a DEALER that pins a different server key
    let ctx = zmq::Context::new();
    let server = generate_curve_keypair().expect("server keys");
    let impostor = generate_curve_keypair().expect("other keys");
    let client = generate_curve_keypair().expect("client keys");
    let (router, endpoint) = curve_router(&ctx, &server);
    let dealer = curve_dealer(&ctx, &client, &impostor.public_key_z85);
    router.set_rcvtimeo(1_000).expect("receive timeout");
    dealer.connect(&endpoint).expect("connect");

    // WHEN the client sends a message
    dealer.send("hello", zmq::DONTWAIT).ok();
    std::thread::sleep(Duration::from_millis(100));

    // THEN the handshake fails and the server receives nothing
    assert_eq!(router.recv_multipart(0).err(), Some(zmq::Error::EAGAIN));
}
