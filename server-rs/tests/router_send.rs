//! `send_to_peer`: a ROUTER send never blocks the data plane and reports a
//! command that was not accepted as undelivered (issue #54). Port of
//! `server_tests/router_send_test.cpp`.

use thewatcher_server::server::router_send::send_to_peer;

/// A ROUTER with `ROUTER_MANDATORY` bound to `endpoint` and a DEALER with
/// routing id `routing_id` connected to it.
struct Pair {
    router: zmq::Socket,
    dealer: Option<zmq::Socket>,
    _ctx: zmq::Context,
}

fn router_on(ctx: &zmq::Context, endpoint: &str, send_hwm: Option<i32>) -> zmq::Socket {
    let router = ctx.socket(zmq::ROUTER).expect("create a ROUTER");
    router.set_linger(0).expect("set linger");
    router.set_router_mandatory(true).expect("set router_mandatory");
    if let Some(hwm) = send_hwm {
        router.set_sndhwm(hwm).expect("set the send high-water mark");
    }
    router.bind(endpoint).expect("bind the ROUTER");
    router
}

fn dealer_to(ctx: &zmq::Context, endpoint: &str, routing_id: &str, receive_hwm: Option<i32>) -> zmq::Socket {
    let dealer = ctx.socket(zmq::DEALER).expect("create a DEALER");
    dealer.set_linger(0).expect("set linger");
    dealer.set_identity(routing_id.as_bytes()).expect("set the routing id");
    if let Some(hwm) = receive_hwm {
        dealer.set_rcvhwm(hwm).expect("set the receive high-water mark");
    }
    dealer.connect(endpoint).expect("connect the DEALER");
    dealer
}

fn pair(endpoint: &str, routing_id: &str, hwm: Option<i32>) -> Pair {
    let ctx = zmq::Context::new();
    let router = router_on(&ctx, endpoint, hwm);
    let dealer = dealer_to(&ctx, endpoint, routing_id, hwm);
    Pair {
        router,
        dealer: Some(dealer),
        _ctx: ctx,
    }
}

#[test]
fn given_a_router_and_a_dealer_with_a_known_routing_id_when_a_payload_is_sent_then_it_is_accepted() {
    // GIVEN a ROUTER and a DEALER with a known routing id
    let pair = pair("inproc://router-send-ok-accepted", "peer-1", None);

    // WHEN a payload is sent to that routing id
    let accepted = send_to_peer(&pair.router, b"peer-1", &[1, 2, 3]);

    // THEN it is accepted
    assert_eq!(accepted, Ok(true));
}

#[test]
fn given_a_router_and_a_dealer_with_a_known_routing_id_when_a_payload_is_sent_then_the_peer_receives_empty_then_payload()
 {
    // GIVEN a ROUTER and a DEALER with a known routing id
    let pair = pair("inproc://router-send-ok-delivered", "peer-1", None);
    let dealer = pair.dealer.as_ref().expect("the dealer");
    dealer.set_rcvtimeo(2000).expect("set the receive timeout");

    // WHEN a payload is sent to that routing id
    assert_eq!(send_to_peer(&pair.router, b"peer-1", &[1, 2, 3]), Ok(true));

    // THEN the peer receives [empty][payload]
    let delimiter = dealer.recv_bytes(0).expect("the delimiter frame");
    assert!(delimiter.is_empty());
    let body = dealer.recv_bytes(0).expect("the payload frame");
    assert_eq!(body.len(), 3);
}

#[test]
fn given_a_router_with_router_mandatory_and_no_peer_when_a_payload_is_sent_to_an_unknown_routing_id_then_the_send_fails_with_ehostunreach()
 {
    // GIVEN a ROUTER with router_mandatory and no peer
    let ctx = zmq::Context::new();
    let router = router_on(&ctx, "inproc://router-send-gone", None);

    // WHEN a payload is sent to an unknown routing id
    let result = send_to_peer(&router, b"nobody", &[1]);

    // THEN the send fails with EHOSTUNREACH
    assert_eq!(result, Err(zmq::Error::EHOSTUNREACH));
}

/// Sends 1 KiB payloads to a peer that never reads until one is refused.
fn fill_until_refused(pair: &Pair, routing_id: &[u8]) -> bool {
    let payload = vec![7_u8; 1024];
    (0..100).any(|_| send_to_peer(&pair.router, routing_id, &payload) == Ok(false))
}

#[test]
fn given_a_send_high_water_mark_of_one_and_a_peer_that_never_reads_when_many_payloads_are_sent_then_a_send_is_refused_without_blocking()
 {
    // GIVEN a ROUTER with a send high-water mark of 1 and a peer that never reads
    let pair = pair("inproc://router-send-full-refused", "peer-2", Some(1));

    // WHEN many payloads are sent
    let refused = fill_until_refused(&pair, b"peer-2");

    // THEN a send is refused without blocking
    assert!(refused, "100 sends to a full queue were all accepted");
}

#[test]
fn given_a_full_send_queue_when_the_peer_reads_then_everything_it_receives_is_a_whole_empty_then_payload_message() {
    // GIVEN a ROUTER with a send high-water mark of 1 and a peer that never read, after a refusal
    let pair = pair("inproc://router-send-full-whole", "peer-2", Some(1));
    assert!(fill_until_refused(&pair, b"peer-2"), "no send was refused");
    let dealer = pair.dealer.as_ref().expect("the dealer");

    // WHEN the peer reads what it was given
    dealer.set_rcvtimeo(200).expect("set the receive timeout");
    let mut whole = 0;
    while let Ok(delimiter) = dealer.recv_bytes(0) {
        // THEN each message is the delimiter, the whole payload and nothing after it
        assert!(delimiter.is_empty(), "the delimiter comes first");
        assert!(dealer.get_rcvmore().expect("rcvmore"));
        let body = dealer.recv_bytes(0).expect("the payload follows its delimiter");
        assert_eq!(body.len(), 1024);
        assert!(!dealer.get_rcvmore().expect("rcvmore"), "nothing after the payload");
        whole += 1;
    }
    assert!(whole >= 1, "the peer received no whole message");
}

#[test]
fn given_a_refused_send_when_the_peer_has_drained_its_queue_then_the_next_payload_is_delivered_whole() {
    // GIVEN a ROUTER with a send high-water mark of 1 whose last send to a slow peer was refused
    let pair = pair("inproc://router-send-after-refusal", "peer-3", Some(1));
    assert!(fill_until_refused(&pair, b"peer-3"), "no send was refused");
    let dealer = pair.dealer.as_ref().expect("the dealer");
    dealer.set_rcvtimeo(200).expect("set the receive timeout");
    while dealer.recv_bytes(0).is_ok() {}

    // WHEN a distinct payload is sent once the peer has read everything
    let accepted = send_to_peer(&pair.router, b"peer-3", b"after-the-refusal");

    // THEN it is accepted and arrives as one whole [empty][payload] message:
    // the refused send left no half-written message behind on the socket
    assert_eq!(accepted, Ok(true));
    dealer.set_rcvtimeo(2000).expect("set the receive timeout");
    assert!(dealer.recv_bytes(0).expect("the delimiter").is_empty());
    assert_eq!(dealer.recv_bytes(0).expect("the payload"), b"after-the-refusal");
    assert!(!dealer.get_rcvmore().expect("rcvmore"));
}
