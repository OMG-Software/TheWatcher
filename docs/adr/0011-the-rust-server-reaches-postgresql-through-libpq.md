# ADR-0011: The Rust server reaches PostgreSQL through libpq

Status: Accepted
Date: 2026-12-08

## Context

`POSTGRES_DSN` is documented as a libpq connection string or `postgresql://`
URI, and the C++ server passed it to libpq unchanged. Operators may therefore
rely on anything libpq accepts: `sslmode=verify-full` with `sslrootcert`,
client certificates (`sslcert`, `sslkey`), `~/.pgpass` and `PGPASSFILE`,
service files (`service=`), the `PG*` environment variables, several hosts with
`target_session_attrs`. The Linux release builds link libpq dynamically and the
Linux packages depend on it (`libpq5` / `libpq`); `scripts/release/linux-build.sh`
fails a server binary that does not link it. The Windows build of the C++ server
had no PostgreSQL support by default (no libpq there), and `--version` says
whether a binary has it.

Checked on 2026-12-08: the pure-Rust `postgres` / `tokio-postgres` 0.19 client
parses only part of that syntax. It has no `verify-ca` / `verify-full`
`sslmode`, no `sslrootcert`, `sslcert` or `sslkey`, and reads neither the
password file, service files nor the `PG*` environment.

## Decision

- The PostgreSQL store calls libpq directly through the `pq-sys` bindings, with
  small RAII wrappers in `rust/server/src/store/postgres*` (as the C++ had
  `postgres_raii.hpp`). The DSN reaches libpq unchanged.
- It is behind the `thewatcher-server` Cargo feature `postgres`. Linux release
  builds enable it and link the distribution's libpq dynamically, as before;
  Windows builds leave it off, as before. Without it, `DB_TYPE=postgres` stops at
  startup with `Unsupported db_type: postgres`, and `--version` says PostgreSQL
  support is disabled.
- The feature `postgres-bundled` compiles libpq from source (without TLS) for
  machines with no libpq, such as a Windows development machine. Releases do not
  use it.

## Alternatives considered

- **The pure-Rust `postgres` crate.** No C library to find at build time, and
  Windows builds would get PostgreSQL support for free. Rejected: a DSN that
  works today with `sslmode=verify-full`, client certificates, a password file or
  a service file would stop working, which breaks the direct replacement
  ([ADR-0010](0010-the-server-is-written-in-rust-for-linux-and-windows.md)).
  Reimplementing those libpq features on top of it would be a second, less
  tested connection-string parser.
- **Always compile libpq from source (`pq-sys/bundled`).** No libpq needed on
  any build machine. Rejected for releases: the bundled build needs OpenSSL
  compiled in for TLS, the packages already depend on the distribution's libpq
  (which gets the distribution's security updates), and linux-build.sh checks
  for the dynamic link.

## Consequences

- A Linux build with PostgreSQL support needs libpq's development files
  (`libpq-dev`, `libpq-devel`), exactly as the C++ build did.
- The store's PostgreSQL code is `unsafe` FFI; every call is wrapped once, with
  a `SAFETY` comment, and the rest of the store uses the wrappers.
- Without a local PostgreSQL the store tests skip; CI runs them against a
  PostgreSQL service with `THEWATCHER_REQUIRE_POSTGRES=1`, which turns a skip
  into a failure.
