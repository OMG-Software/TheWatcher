# ADR-0009: The Rust agent builds libzmq with libsodium

Status: Accepted
Date: 2026-12-08

## Context

The server only accepts agents over ZeroMQ CURVE (SEC-08); the agent's DEALER
and enrollment sockets need a libzmq that has the CURVE mechanism. The C++ build
gets it from libzmq 4.3.5 compiled with libsodium 1.0.20 (`subprojects/`).

What was checked on 2026-12-08 for the Rust agent:

- The `zmq` crate 0.10.0 (the maintained ZeroMQ binding) depends on `zmq-sys`
  0.12.0, which always compiles libzmq from source through `zeromq-src` and
  passes it no libsodium. `zeromq-src` then leaves `ZMQ_HAVE_CURVE` undefined:
  `zmq::has("curve")` is false, and CURVE socket options fail. It has no feature
  or environment variable to change that.
- `zeromq-src` 0.3.6 (libzmq 4.3.5, the version the C++ build uses) does build
  CURVE when it is given a libsodium location.
- `libsodium-sys-stable` 1.24.6 provides libsodium: on Linux it builds the source
  bundled in the crate (signature checked) with `./configure && make`; on Windows
  with MSVC it downloads libsodium's signed prebuilt static library during the
  build and checks the signature. For that prebuilt library it reports an include
  directory that does not exist (`<install>/include`; the headers are in
  `<install>/libsodium/include`).
- Pure-Rust ZeroMQ implementations: `zeromq` (zmq.rs) has no CURVE. `rzmq` has
  CURVE (through `dryoc`), but I did not check that its CURVE handshake, ZMTP
  heartbeats and ZAP behaviour interoperate with libzmq 4.3.5.

## Decision

- `common-rs/vendor/zmq-sys` (first `agent-rs/vendor/zmq-sys`) is a copy of `zmq-sys` 0.12.0 whose source is
  unchanged and whose build script gives `zeromq-src` 0.3.6 the libsodium of
  `libsodium-sys-stable`. The workspace's `[patch.crates-io]` puts it in place of
  the published `zmq-sys`. The build script also works around the wrong MSVC
  include directory and defines `SODIUM_STATIC` (libsodium is linked statically).
- libzmq and libsodium are linked statically into `TheWatcherAgent`; the package
  needs neither at run time.
- `agent-rs/agent/tests/zmq_curve.rs` fails if the linked libzmq has no CURVE or
  if a CURVE handshake with a pinned server key does not work.

## Alternatives considered

- **The published `zmq-sys`.** No patch to carry, which is attractive. Rejected:
  it has no CURVE, so the agent could not connect to the server at all. Removing
  the patch makes `zmq_curve.rs` fail.
- **libzmq's bundled TweetNaCl** instead of libsodium (`ZMQ_USE_TWEETNACL`). No
  second library to build. Rejected: libzmq itself warns that its TweetNaCl copy
  has not been audited, `zmq-sys` deliberately does not use it, and the server
  uses libsodium.
- **Link the system libzmq** (the distribution's package on Linux, vcpkg on
  Windows). The distributions' libzmq has CURVE. Rejected: each package would
  depend on the distribution's libzmq version instead of the one the server is
  tested with, and Windows would need a second package manager in the build.
- **A pure-Rust ZeroMQ with CURVE (`rzmq`).** No C or C++ compiler needed, which
  is what "platforms that can build Rust" first suggests. Rejected for now: the
  agent's security depends on the CURVE handshake, and interoperability with the
  server's libzmq has not been shown. Revisit if it is.

## Consequences

- Building the Rust agent needs a C and C++ compiler (libzmq, libsodium) and, on
  Linux, `make`. On Windows the build downloads libsodium's prebuilt library once
  per clean build, so an offline Windows build needs that archive in place.
- The patch must follow `zmq` releases: when `zmq` moves to a newer `zmq-sys`,
  update the copy (or drop it if upstream can link libsodium).
- libsodium in the Rust agent is whatever `libsodium-sys-stable` ships (1.0.22
  stable for 1.24.6 on Windows), newer than the C++ build's 1.0.20; CURVE is the
  same protocol in both.
