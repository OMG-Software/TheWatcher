# zmq-sys (patched)

A copy of [zmq-sys](https://crates.io/crates/zmq-sys) 0.12.0 from
<https://github.com/erickt/rust-zmq>, dual-licensed MIT OR Apache-2.0 by its
authors. `src/` is the upstream source, unchanged.

Only `build/main.rs` and `Cargo.toml` differ: libzmq 4.3.5 (zeromq-src) is
compiled with `ZMQ_HAVE_CURVE` and linked against libsodium from
[libsodium-sys-stable](https://crates.io/crates/libsodium-sys-stable). Upstream
links no libsodium, so its libzmq has no CURVE, and the agent's data plane is
CURVE encrypted.

libsodium-sys-stable builds libsodium from its bundled, signature-checked
source on Linux (needs a C compiler and `make`). On Windows (MSVC) it downloads
libsodium's signed prebuilt static library during the build and checks the
signature.

The workspace's `Cargo.toml`, at the repository root, patches crates.io's
zmq-sys with this copy. Drop the copy once upstream offers a way to build
libzmq with libsodium.
