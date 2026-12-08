# ADR-0012: The Rust server uses libsodium for passwords, hashes and tokens

Status: Accepted
Date: 2026-12-08

## Context

The C++ server stored every dashboard password as a libsodium
`crypto_pwhash_str` string (Argon2id at the "interactive" limits: 2 passes,
64 MiB), hashed session tokens and agent config revisions with
`crypto_hash_sha256`, drew session tokens and command ids from
`randombytes_buf`, and compared enrollment tokens with `sodium_memcmp`.
Databases written by it hold those password hashes, so the Rust server has to
verify them.

The Rust workspace already compiles libsodium (through `libsodium-sys-stable`)
and links it statically, because libzmq needs it for CURVE
([ADR-0009](0009-the-rust-agent-builds-libzmq-with-libsodium.md)). The Rust
agent uses pure-Rust crates (`x25519-dalek`, `blake2`) for its own key handling.

## Decision

The server calls libsodium for these operations, through one module,
`rust/server/src/sodium.rs`, that wraps each call safely (`hash_password`,
`verify_password`, `sha256`, `random_bytes`, `random_hex`, `constant_time_eq`).
No other module calls libsodium directly.

## Alternatives considered

- **RustCrypto crates (`argon2`, `sha2`) and `getrandom`.** Pure Rust and the
  style of the agent's crypto, which is attractive. Rejected: the hashes are
  stored data, and the same library that wrote them is the surest way to verify
  them and to write new ones in the same form; libsodium is already compiled
  into the binary, so these crates would add code without removing any; and an
  unoptimised Argon2 in debug builds makes every test that creates a user take
  seconds, while libsodium is always built optimised.

## Consequences

- Password hashes, token hashes and config revisions are byte-for-byte what the
  C++ server produced; an existing database needs no migration.
- The server depends on `libsodium-sys-stable` directly, at the version
  `zmq-sys` uses, so there is still one libsodium in the binary. When the
  vendored `zmq-sys` moves to another `libsodium-sys-stable`, move this
  dependency with it.
- `sodium.rs` contains `unsafe` FFI calls, each with a `SAFETY` comment.
