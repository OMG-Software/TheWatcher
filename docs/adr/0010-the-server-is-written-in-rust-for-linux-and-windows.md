# ADR-0010: The server is written in Rust, for Linux and Windows only

Status: Accepted
Date: 2026-12-08

## Context

Until 0.11 the server was written in C++20 and built with Meson on Linux,
Windows and FreeBSD. 0.11.0 added a Rust agent for Linux and Windows
([ADR-0008](0008-linux-and-windows-packages-ship-the-rust-agent.md)); the C++
agent stayed for FreeBSD and source builds.

On 2026-12-08 the project owner asked for the server to be rewritten in Rust as
a direct replacement, and decided, when asked:

- the Rust server supports Linux and Windows only;
- FreeBSD loses the server: its package keeps the C++ agent only;
- the PostgreSQL store is tested in CI only (a PostgreSQL service there),
  never against PostgreSQL binaries downloaded on a developer's machine.

"Direct replacement" means everything an operator, a package script, an agent
or the dashboard relies on stays the same: the binary name `TheWatcherServer`,
`TheWatcherServer.conf` and its keys, the command line and exit codes, the
Windows service, the REST API (paths, JSON, status codes, error messages), the
SQLite and PostgreSQL schemas (an existing database opens unchanged), the wire
protocol, and the CURVE/ZAP rules agents are admitted by.

## Decision

- The server is the `thewatcher-server` package in `server-rs/`, beside the
  agent's `agent-rs/`, as the C++ code has `agent/` beside `common/`. Code the
  agent and the server share lives in `common-rs/`: the `thewatcher` library
  (wire protocol, CURVE keys, text safety, ...), the new `thewatcher-host`
  library (signals, Windows service, service definitions, ZeroMQ socket
  settings) and the patched `vendor/zmq-sys`. All of them are members of one
  Cargo workspace whose `Cargo.toml` and `Cargo.lock` are at the repository
  root, so the agent and the server build against the same locked
  dependencies and the same zmq-sys patch.
- The C++ server (`server/`), its tests (`server_tests/`, `integration_tests/`)
  and the test helpers only they use are removed. Meson builds the C++ agent
  only.
- The Linux packages and the Windows installer ship the Rust server. The FreeBSD
  package ships the C++ agent only; its server rc.d script and setup are removed.
- The C++ agent's end-to-end tests run against the Rust server, so the C++
  agent stays proven against the only server there is.

## Alternatives considered

- **Keep the C++ server for FreeBSD.** FreeBSD users would keep a server.
  Rejected by the owner: two servers would have to stay identical in every
  behaviour listed above, and every server change would be made twice.
- **Port the Rust server to FreeBSD as well.** One server everywhere. Rejected
  by the owner: the Rust code targets Linux and Windows (the shared library stops
  the build elsewhere), and FreeBSD cannot be assumed to have a Rust toolchain,
  the reason the C++ agent was kept there.
- **Rewrite gradually** (the Rust server behind the C++ one, or one subsystem at
  a time). Smaller steps. Rejected: the packages switch to the new server at
  once, so it has to do everything the C++ server did, and a mixed server would
  need a boundary that does not exist today.
- **One `rust/` folder holding every crate.** The first layout of this rewrite:
  the workspace in one place, away from the Meson files. Replaced at the
  owner's request so each Rust folder sits beside its C++ counterpart.
- **Separate workspaces for `agent-rs/` and `server-rs/`.** Each program
  stands alone. Rejected: two lock files and two copies of the zmq-sys patch
  would have to be kept in step by hand, and the shared crates would belong to
  neither workspace.

## Consequences

- A FreeBSD host that ran the server needs the server moved to Linux or Windows
  before upgrading; its agents keep working against the new server, because the
  wire protocol is unchanged.
- The C++ agent and `common/` remain, so the wire protocol and the agent config
  format are still defined in two languages; a change to either is made in both,
  as ADR-0008 already requires.
- Building a server needs a Rust toolchain plus a C and C++ compiler (libzmq,
  libsodium, SQLite are compiled in) and, for PostgreSQL support, libpq.
