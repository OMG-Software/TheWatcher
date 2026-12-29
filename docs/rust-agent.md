# Rust Agent

TheWatcher has two agents. They speak the same protocol and read the same
config, take the same command line and install as the same service:

- the **C++ agent** in `agent/`, built with Meson;
- the **Rust agent** in `agent-rs/`, built with Cargo (with the code it shares
  with the server in `common-rs/`).

The server cannot tell which one it is talking to, and the dashboard shows both
the same way. The server is written in Rust too ([Rust server](rust-server.md));
it lives in the same Cargo workspace.

## Which agent runs where

| Platform | Package or installer ships | Source build |
| --- | --- | --- |
| Linux (deb, rpm, Arch, Alpine) | Rust agent | Either: `cargo` or Meson |
| Windows (Inno Setup installer) | Rust agent | Either: `cargo` or Meson |
| FreeBSD package | C++ agent | C++ agent (Meson) |
| Other Unix systems | — | C++ agent (Meson) |

The Rust agent builds only for Linux and Windows. On any other target the
crate stops with a `compile_error!`, so a port to a new system is a deliberate
change and does not silently compile a half-working agent. The C++ agent stays
supported on every platform, so older and less common Unix systems keep a
working agent.

Why the packages switched, and why the C++ agent is kept, is in
[ADR-0008](adr/0008-linux-and-windows-packages-ship-the-rust-agent.md).

## Drop-in replacement

On Linux and Windows, upgrading from a package or installer that shipped the
C++ agent needs no operator action:

- The binary has the same name, `TheWatcherAgent` (`TheWatcherAgent.exe` on
  Windows), and is installed in the same place.
- It reads and writes the same `TheWatcherAgent.conf`, with the same keys,
  defaults, ranges and error messages ([Configuration](configuration.md)). It
  keeps the agent id, CURVE keypair and pinned server key the C++ agent wrote,
  so the server sees the same, already approved agent.
- It takes the same options (`--config`, `--init-config`, `--install-service`
  and the rest; see [Running](running.md)) and exits with the same status
  codes.
- On Windows it registers the same service, under the same name, with the same
  arguments. Restart after a failure is still set by the installer
  ([ADR-0004](adr/0004-the-agent-is-restarted-only-after-a-failure.md)).
- On the wire it sends the same CBOR frames (protocol version 2) and accepts
  the legacy 4-element frames. The protocol tests check that the bytes equal
  what the C++ agent's libcbor encoder produces.

## Layout

```text
Cargo.toml          Workspace, at the repository root: members, minimum Rust
                    version, lints, release profile and the zmq-sys patch.
Cargo.lock          Committed; every build uses --locked.
rustfmt.toml        Formatting (cargo fmt).
agent-rs/           The TheWatcherAgent binary and its library: command line,
                    enrollment, runtime threads.
server-rs/          The TheWatcherServer binary (docs/rust-server.md).
common-rs/          Shared by the agent and the server:
  thewatcher/       Library: protocol, config, crypto, collectors, logging,
                    outbox. No networking, so it builds and is tested on its own.
  host/             thewatcher-host: signals, the Windows service, service
                    definitions, ZeroMQ settings.
  vendor/zmq-sys/   zmq-sys 0.12, patched to build libzmq with libsodium (CURVE).
```

### Where each C++ piece went

| C++ | Rust |
| --- | --- |
| `common/protocol.hpp` | `thewatcher::proto` |
| `common/metrics.hpp` | `thewatcher::metrics` |
| `common/commands.hpp` | `thewatcher::commands` |
| `common/collector_config.hpp` | `thewatcher::collector_config` |
| `common/crypto.hpp` | `thewatcher::crypto` |
| `common/agent_limits.hpp` | `thewatcher::limits` |
| `common/log_settings.hpp` | `thewatcher::log_settings` |
| `common/log_pattern.hpp` | `thewatcher::log_pattern` |
| `common/SingleLog.hpp` | `thewatcher::logging` |
| `common/secure_file.*` (the agent's part) | `thewatcher::secure_file` |
| `std::stop_source` | `thewatcher::stop` |
| `agent/config.*` | `thewatcher::config` |
| `agent/outbox.hpp` | `thewatcher::outbox` |
| `agent/collectors/*` | `thewatcher::collectors::*` |
| host name, platform, OS name and version, uptime | `thewatcher::sysinfo` |
| `agent/collector_set.hpp` | `thewatcher_agent::collector_set` |
| `agent/enrollment.*` | `thewatcher_agent::enrollment` |
| `common/zmq_limits.hpp`, `zmq_liveness.hpp`, `zmq_retry.hpp` | `thewatcher_host::zmq_settings` (re-exported as `thewatcher_agent::zmq_settings`) |
| `agent/agent.*` | `thewatcher_agent::runtime` |
| `agent/main.cpp` | `thewatcher_agent::{app, cli}`, `agent/src/main.rs` |
| `common/signal_guard.*`, `common/stop_relay.hpp` | `thewatcher_host::signals` (re-exported as `thewatcher_agent::signals`) |
| `common/windows_service.*` | `thewatcher_host::{service, service_definition}` and `thewatcher_agent::service_definition` |

The threading model is the C++ one
([Architecture](architecture.md#agent-threading-and-shutdown)). One IO thread
owns the DEALER socket and never blocks. One collection thread owns the
collectors. A heartbeat thread runs its own timers. A single `StopSource` stops
them all. Locks are held only through guards, and `Drop` joins every thread.

## ZeroMQ and libsodium

The `zmq` crate's own `zmq-sys` builds libzmq without CURVE, so the data plane
could not be encrypted. `common-rs/vendor/zmq-sys` is the same crate, patched in
through `[patch.crates-io]`, that builds libzmq 4.3.5 with libsodium from
`libsodium-sys-stable`. Both are compiled from source and linked statically, so
the binary needs neither installed.
[ADR-0009](adr/0009-the-rust-agent-builds-libzmq-with-libsodium.md) records
the choice and its alternatives. `common-rs/vendor/zmq-sys/README.md` says
what differs from upstream (only `build/main.rs` and `Cargo.toml`). On Windows,
`libsodium-sys-stable` downloads libsodium's signed prebuilt static library
during the build and checks its signature, so a Windows build needs network
access the first time.

`agent/tests/zmq_curve.rs` fails if the linked libzmq loses CURVE.

## Building

Toolchain setup, the minimum Rust version and the CI jobs are in
[Build Environment](build-environment.md#rust-server-and-agent). In short, from
the repository root:

```powershell
cargo build --release --locked      # target\release\TheWatcherAgent.exe
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

The release workflow builds the packaged agent with the toolchain pinned by
`RUST_VERSION` ([Rolling Release](releases.md)).

## Testing

- **Unit and integration tests** (`cargo test --workspace --locked`) are
  written GIVEN/WHEN/THEN, one behaviour each, named
  `given_<state>_when_<action>_then_<outcome>`. They port the scenarios of the
  C++ tests in `agent_tests/` and `common_tests/`, so both agents are held to
  the same behaviour.
- **Live collector tests** read the machine the tests run on (its CPUs, disks,
  interfaces and the test process itself), as the C++ tests do.
- **End-to-end test** (`agent/tests/e2e_server.rs`). It starts the Rust
  server binary (CURVE keys, a fresh SQLite database), reads the global tenant's
  token with `--print-enrollment-token`, and starts the
  Rust `TheWatcherAgent` binary with it. It approves the enrollment through the REST
  API and checks that metrics arrive and that the server key and its
  fingerprint are pinned in the agent's config. A second scenario sends a
  disconnect through the REST API and checks that the agent exits with status
  0. The test needs the server binary, so it is `#[ignore]`d in a plain
  `cargo test`. Run it with the path in `THEWATCHER_SERVER_BIN`:

  ```powershell
  cargo build -p thewatcher-server --locked
  $env:THEWATCHER_SERVER_BIN = "$PWD\target\debug\TheWatcherServer.exe"
  cargo test -p thewatcher-agent --test e2e_server --locked -- --ignored
  ```

  With `--ignored` and no `THEWATCHER_SERVER_BIN`, the test fails rather
  than passing without having run. The server refuses a config directory
  whose parent directories other accounts can change, which on Windows can
  include `%TEMP%` and the repository, so on Windows the test works under
  `%ProgramData%`, elsewhere under the temp directory. `THEWATCHER_E2E_DIR`
  picks another base directory. Each run removes its own directory.

  The server binds three loopback ports that the test picks while they are
  free. The test has to release them for the server to bind, and another
  process can take one in between. The server then exits while starting, and
  the test starts it again on new ports, up to three times. Each attempt's
  output is in `server-<attempt>.out` in the test directory.

## Differences from the C++ agent

The Rust agent reports the same values as the C++ agent wherever the C++
behaviour is deliberate. Both agents report the Windows OS version as
`Windows NT`, no per-core CPU figures on Windows, and an empty process
`username` on Windows. The differences below are deliberate. Anything else that
differs is a bug.

### Log monitoring

- **Journal and Event Log.** Only the Rust agent reads journal and Event Log
  monitors ([Configuration](configuration.md#journal-and-event-log-monitors)).
  The C++ agent skips them, as it skips any monitor without a file path, and
  the server always sends them without one.
- **Regex engine.** Patterns are compiled with the Rust `regex` crate instead
  of C++ `std::regex` (ECMAScript). The `regex` crate runs in linear time, so a
  pattern cannot backtrack exponentially. The structural check from #169
  (`thewatcher::log_pattern`, the same rules the server applies) still runs, so
  both agents refuse the same patterns before compiling them. Matching is byte-wise with Unicode
  off, which is closest to `std::regex` on narrow characters: `.` matches any
  byte, and `\d`, `\w` and `\b` are ASCII only. A line that is not UTF-8 is
  reported with its invalid bytes replaced.
- **Syntax the two engines read differently.** A pattern the server accepts
  can still fail to compile in the Rust agent. That monitor is then skipped
  with a warning in the agent log, as the C++ agent does with an invalid
  pattern. The cases are:
  - look-ahead, `(?=…)` and `(?!…)`, which Rust refuses;
  - a bare `[` inside a character class, which Rust reads as a nested class
    (write `[\[(]`, not `[[(]`);
  - `&&`, `--` and `~~` inside a class, which are class operators in Rust;
  - `\<` and `\>`, which are word boundaries in Rust, not literal `<` and `>`;
  - `\cX`, `\0` and `\1`-style escapes, which Rust refuses;
  - a lone `x{` or `a{,3}`, which Rust refuses.

  Rust also accepts some patterns that ECMAScript refuses, such as the inline
  flags `(?i)` and `(?s)` and named groups `(?P<name>…)`.
- **Line length searched.** The C++ agent matches only the first 4 KiB of a
  line, to bound `std::regex`'s stack use (#140). The Rust agent searches the
  whole line, up to the 64 KiB line limit both agents apply, so a match beyond
  4 KiB raises a log match there and not in the C++ agent. `$` matches only at
  the real end of the line in both.
- **Path checks.** On Linux, a configured path with a `..` after a directory
  that does not exist is refused (fail closed): the `..` cannot be resolved on
  disk, and left in place it would keep an allowed prefix on a path that climbs
  out. The C++ agent normalises it. On Windows both agents resolve every `..`
  by name first, as Windows does when it opens a path, and then check the
  result. On Windows, the `\\?\` prefix is removed only from drive and UNC
  paths before comparing them with `LOG_ALLOWED_DIRS`.
- **Where the opened file lives.** After opening a log file, an agent asks the
  OS where the opened file really is and, when the OS can say, checks that
  against `LOG_ALLOWED_DIRS` again, which catches a directory in the path
  swapped for a symlink after the first check. Both agents ask `/proc/self/fd`
  on Linux and `GetFinalPathNameByHandleW` on Windows; the C++ agent also asks
  `F_GETPATH` on macOS. When the OS cannot say:
  - On Windows, neither agent reads the file.
  - On Linux without `/proc`, the Rust agent does not read the file and logs a
    warning. The C++ agent reads it after checking only the path it opened.
  - On FreeBSD and other Unix systems, which only the C++ agent supports, it
    has no way to ask, so it always relies on its check before the open;
    failing closed there would stop all log monitoring.

### Runtime

- **A failing collector.** An error from one collector is logged, and the
  other collectors still report and the snapshot is sent. In the C++ agent an
  exception from one collector ends the pass, and no snapshot is sent. A
  status request (`GET_STATUS`) is therefore always acknowledged as sent; the
  C++ agent's `status collection failed` acknowledgement does not occur.
- **A failing worker thread.** If a worker thread panics, or the IO thread
  can no longer poll its sockets, the agent stops, logs why, and exits with
  status 1. Under the Windows service manager it stops with a service-specific
  error. Either way the service manager restarts it
  ([ADR-0004](adr/0004-the-agent-is-restarted-only-after-a-failure.md)). The
  C++ agent ended the process in these cases.
- **A malformed server message.** A message from the server is read whole,
  and one that is not exactly an empty delimiter and a payload is dropped
  with a warning. The C++ agent read two parts, and a message with more parts
  could leave it reading the rest as the next message.
- **Command-line arguments that are not valid Unicode.** An argument that is
  not valid UTF-8 (on Windows, UTF-16 with an unpaired surrogate) is refused
  with `Argument is not valid Unicode: ...` and exit status 1, rather than
  changed into a different path: the agent keeps its config path as text,
  where the C++ agent took the bytes as they were. `--help` and `--version`
  still act when such an argument comes after them.
- **Sockets** are created when the agent starts, not when it is constructed.

### Processes

- A `/proc/<pid>/stat` line that cannot be parsed is skipped. The C++ agent
  reported that process with zeros.
- If the process table cannot be read at all, the agent logs an error and
  sends no process list for that pass. The C++ agent sent an empty list without
  logging.
- CPU percent compares a process only with an earlier sample of the same
  process. Each sample keeps the process's start time (`starttime` from
  `/proc/<pid>/stat` on Linux, the creation time from `GetProcessTimes` on
  Windows), so a new process that reuses an exited one's pid reports 0 on its
  first update, like any new process. The C++ agent keys its samples by pid
  alone and reports the difference between the two processes.

### Logged-in users

On Linux the Rust agent asks systemd-logind first and reads `utmp` when it
cannot; the C++ agent reads only `utmpx`, so on a distribution that no longer
keeps that file it reports that it cannot tell.

### Config

If `TheWatcherAgent.conf` has only one half of the agent's CURVE key pair, the
other half is filled in so the two still match, and the file is saved:

- `AGENT_SECRET_KEY` without `AGENT_PUBLIC_KEY`: the public key is derived from
  the secret key. A secret key that is not a 40-character Z85 CURVE key stops
  the agent with an error naming `AGENT_SECRET_KEY`.
- `AGENT_PUBLIC_KEY` without `AGENT_SECRET_KEY`: a public key is useless
  without its secret, so both are replaced with a new pair (logged as a
  warning).

The C++ agent fills the missing half from an unrelated new pair, so the agent
then fails every CURVE handshake. When both keys are present, neither agent
checks that they belong together.

### Signals

The C++ agent blocked `SIGINT` and `SIGTERM` in every thread but one, and on
Linux its console Ctrl-C did nothing. The Rust agent installs ordinary handlers
and leaves thread signal masks alone, so Ctrl-C and `SIGTERM` always stop it.
A signal can then interrupt a ZeroMQ call on any thread, so every blocking or
polling ZeroMQ call is retried on `EINTR` (`thewatcher_agent::zmq_settings`).

### Windows service registration

`sc qc TheWatcherAgent` shows the service's command line quoted slightly
differently from the C++ agent's. The arguments the service receives are the
same.

## Changing the agent

Until the C++ agent is retired, a change to agent behaviour is made in both
agents, with the same tests in both (`agent_tests/` and the matching file under
`agent-rs/tests/` or `common-rs/*/tests/`). This holds for collectors, commands, config keys and the
protocol. [Development](development.md#adding-a-new-collector-end-to-end) lists
the steps for a new collector in each agent.
