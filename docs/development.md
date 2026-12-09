# Development

This document covers the repository layout, common build/test commands, and the
work required to extend TheWatcher end to end. The server is Rust
([Rust server](rust-server.md)); the agent exists in Rust and in C++
([Rust agent](rust-agent.md)).

## Repository Layout

```text
agent/              C++ agent runtime, config, enrollment, collectors.
agent/collectors/   CPU, memory, disk, process, network and log collectors.
agent_tests/        Agent config and collector contract tests.
agent-rs/           Rust agent: the TheWatcherAgent binary, its library and
                    tests (docs/rust-agent.md).
common/             The C++ agent's shared protocol, commands, metrics, crypto, logging, service helpers.
common_tests/       Tests for shared helpers.
common-rs/          What the Rust agent and server share: thewatcher (protocol,
                    crypto, config, collectors, logging), host (signals,
                    Windows service, ZeroMQ settings) and vendor/zmq-sys (the
                    patched zmq-sys that builds libzmq with CURVE).
dashboard/          React + TypeScript + Vite dashboard.
docs/               Operator and developer documentation.
plans/              dev-task-planner task plans.
scripts/            Cross-platform build-environment setup scripts and the
                    RAII-lock checker (check_raii_locks.py).
server-rs/          Rust server: the TheWatcherServer binary, its library and
                    tests (docs/rust-server.md).
test_support/       Header-only helpers shared by the C++ agent tests (temp
                    directories, free ports, timing, background calls).
subprojects/        Meson wrap files and packagefile overlays for libsodium,
                    libzmq, libcbor, and WrapDB-tracked dependencies of the
                    C++ agent.
Cargo.toml          The Cargo workspace of agent-rs/, server-rs/ and
                    common-rs/; Cargo.lock beside it is committed.
```

## Core Build Targets

The server and the Rust agent are built and tested with Cargo from the
repository root, where the workspace's `Cargo.toml` is
([Rust server](rust-server.md#building-and-testing)):

```powershell
cargo build --release --locked      # target\release\TheWatcherServer.exe, TheWatcherAgent.exe
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Run one test file or one test with `cargo test -p thewatcher-server --test
store_users --locked`, or `cargo test -p thewatcher-server --locked
<substring of a test name>`. Tests are named
`given_<state>_when_<action>_then_<outcome>`.

The server's PostgreSQL support is the cargo feature `postgres` (it needs
libpq's development files); the PostgreSQL store tests exist only with it and
skip unless `THEWATCHER_POSTGRES_TEST_DSN` is set ([PostgreSQL
Tests](#postgresql-tests)):

```bash
cargo test --workspace --locked --features thewatcher-server/postgres
```

Meson builds only the C++ agent and its tests, and the repository's lint and
release-script tests:

```bash
meson compile -C builddir-release TheWatcherAgent
meson test    -C builddir-release --suite thewatcher --print-errorlogs
```

Names after `meson test -C <dir>` are Meson test names, not executable target
names. List them with `meson test -C builddir-release --list`.

The C++ agent is also tested against the Rust server: the `cpp-agent-e2e` CI
job runs `server-rs/tests/e2e_cpp_agent.rs`
([Rust server](rust-server.md#end-to-end-tests)). The Rust agent's end-to-end
test runs the other way round.

Dashboard:

```powershell
cd dashboard
npm.cmd install
npm.cmd run build
npm.cmd test      # Vitest + jsdom + React Testing Library UI tests; see docs/dashboard.md
```

## Coding Standards

- Rust code is edition 2024, formatted with `cargo fmt` (`rustfmt.toml`)
  and clean under `cargo clippy ... -D warnings`. The workspace lints deny
  `unsafe_op_in_unsafe_fn`, `unused_must_use`, `clippy::undocumented_unsafe_blocks`
  (every `unsafe` block carries a `// SAFETY:` comment) and
  `clippy::mem_forget`. The minimum Rust version is `rust-version` in
  `Cargo.toml`; CI builds with it.
- C++ code (the agent and `common/`) is C++20.
- Format C++ with the repository `.clang-format`. CI runs
  `clang-format --dry-run --Werror` (version 22.1.5, installable with
  `pip install --only-binary :all: clang-format==22.1.5`) over every tracked
  first-party C++ file (`*.cpp`, `*.hpp`, `*.h` outside `subprojects/`) and
  fails the build on any difference. Third-party overlays under
  `subprojects/packagefiles/` are not checked. Whole-tree reformatting commits are listed in
  `.git-blame-ignore-revs`; run
  `git config blame.ignoreRevsFile .git-blame-ignore-revs` once so
  `git blame` skips them.
- SonarCloud automatic analysis reads `.sonarcloud.properties`. Test
  directories and `*.test.ts(x)` files are excluded from duplication
  detection only (BDD scenarios repeat setup deliberately); keep shared
  setup in helpers when it carries logic.
- Hold every lock through an RAII wrapper: `std::scoped_lock`,
  `std::lock_guard`, `std::unique_lock`, `std::shared_lock` or a project RAII
  type. Never call bare `lock()`, `unlock()`, `try_lock()`,
  `lock_shared()` (and their variants), `std::lock`/`std::try_lock`, or an OS
  lock function (`pthread_mutex_lock`, `EnterCriticalSection`,
  `AcquireSRWLockExclusive`, ...). To wait for a lock that a `unique_lock`
  could not take, construct a new `unique_lock` and move-assign it rather
  than calling `lock()` on the old one; to release early, end the scope.
  Only an exceptional case may break the rule, such as the inside of a
  project RAII type, or `std::weak_ptr::lock()`, which is not a mutex.
  Justify it on the same line or on a comment-only line directly above:
  `// raii-lock-exception: <reason>`. `scripts/check_raii_locks.py` enforces
  this. It runs as the `RAII locks` CI job and as the meson tests
  `raii_locks_checker` (the checker's own tests) and `raii_locks` (the
  source tree) in the `lint` suite. Run it locally with
  `python3 scripts/check_raii_locks.py .`. It is a textual check: it blanks
  comments and string literals, then matches the calls by name. It skips
  third-party and build directories: `subprojects/`, `node_modules/`, hidden
  directories, Meson build directories and directories tagged with a
  `CACHEDIR.TAG` (Cargo's `target/`, which holds libzmq's sources).
  The Rust code holds its locks through guards (`MutexGuard` and friends), which
  the language enforces, and `clippy::mem_forget` is denied so a guard cannot be
  leaked. The checker reads C++ only.
- Release builds on Ubuntu turn on glibc's `_FORTIFY_SOURCE`, which marks
  functions such as `system()` and `write()` `warn_unused_result`; with
  `werror=true` an ignored result fails the build. Debug builds do not, so
  use the result (assert on it, or attach it with Catch2's `UNSCOPED_INFO`)
  and check warnings with a `--buildtype=release` build before pushing.
- Save every source file as UTF-8. `vite build` rejects any other encoding,
  and `dashboard/src/sourceEncoding.test.ts` fails the unit tests when a file
  under `dashboard/src` is not valid UTF-8. It checks every file whatever its
  extension and skips only binary assets (images, fonts, media); add a new
  binary type to its `binaryAsset` list. On Windows, PowerShell 5.1's
  `Set-Content` writes the ANSI code page unless you pass `-Encoding utf8`.
- Keep top-level C++ namespace as `thewatcher`.
- Prefer structured types in `common/metrics.hpp`, `common/protocol.hpp`, and
  `common/commands.hpp` over ad hoc strings.
- Use BDD-style tests with `GIVEN`, `WHEN`, and `THEN` (in Rust, a test named
  `given_<state>_when_<action>_then_<outcome>` with the three words as comments).
- To check that a call such as `stop()` or `run()` returns within a deadline,
  run it with `thewatcher::test::BackgroundCall` from
  `test_support/background_call.hpp`, not `std::async`. It runs the call on a
  `std::jthread` and rethrows the call's exception from `get()`. Destruction
  joins the thread, so a test that stops waiting must first make the call
  return.
- Add tests before behavior changes.
- Make test scratch directories with `ScopedTempDir`
  (`test_support/temp_dir.hpp`). It creates a randomly named, owner-only
  directory under `.tmp/` in the build directory and removes it afterwards.
  Do not use the system temp directory: it is publicly writable, and
  SonarCloud flags it (rule S5443). The one exception is
  `private_directory_test`, which needs every ancestor of its scratch path
  to pass the private-directory check, so it uses `%ProgramData%` on Windows
  and the system temp directory elsewhere.
- Update docs for every behavior or workflow change.
- For security-sensitive changes, update [Threat Model](threat-model.md) with
  the affected asset, trust boundary, mitigation, and residual risk.
- Bump the `version` in `meson.build` and update `CHANGELOG.md` for each
  change set.
- Meson builds ZeroMQ and libsodium for the C++ agent as local static
  subprojects from `subprojects/*.wrap` plus `subprojects/packagefiles/`; do
  not add vcpkg, pkg-config, or system package assumptions for these
  dependencies. The opt-in `-Dsystem_zeromq=true` option is for packagers only.
  The Rust build compiles libzmq (with CURVE) and libsodium from source too
  (`common-rs/vendor/zmq-sys`, `libsodium-sys-stable`) and links them statically.
- `meson.build` owns the version. Keep `dashboard/package.json`, `Cargo.toml` (and the workspace entries of `Cargo.lock`),
  `dashboard/package-lock.json`, `packaging/windows/TheWatcher.iss` and
  `CHANGELOG.md` in step; the `version_consistency` test fails otherwise.
- PostgreSQL support in the server is the cargo feature `postgres` (and
  `postgres-bundled` for a machine without libpq); see
  [Rust server](rust-server.md#postgresql).
- Server tests that need the whole server start it with `ServerFixture` /
  `ServerRunner` (`server-rs/tests/support/`), which gives the server
  `tcp://127.0.0.1:*` for both ZeroMQ endpoints and API port `0`, waits for
  startup and reads the actual endpoints back (`Server::router_endpoint()`,
  `enrollment_endpoint()`, `api_port()`; valid once startup has succeeded). Do
  not probe a port, release it and bind it later: another process can take it
  in between. A test that restarts a server on the same port may rebind the
  explicit port it read back. The C++ agent tests still use
  `free_zmq_endpoint()` in `test_support/net_helpers.hpp`, which releases the
  port before the caller binds it and is unique within one process only, so new
  tests should not use it.
- Keep the API's route handlers synchronous and self-contained: they run on a
  blocking pool (`server-rs/src/api/server.rs`), and shared authorization,
  session and command helpers live on `Api`, not in closures built during route
  setup.

## PostgreSQL Tests

The PostgreSQL store is compiled with the cargo feature
`thewatcher-server/postgres` (libpq's development files: `libpq-dev` on
Debian/Ubuntu, `libpq-devel` on Fedora; `scripts/setup-build-env-linux.sh`
installs them). With the feature, two test files exist besides the SQLite ones:

- the store scenarios (`server-rs/tests/store_*.rs`, run through the
  `store_scenarios!` macro in `tests/support/store_backend.rs`) each run against
  a `SqliteStore` and a `PostgresStore`, the latter in its own throwaway
  schema, so the two backends are held to one contract;
- `store_postgres.rs` has the PostgreSQL-only scenarios: migration of an old
  schema, non-public schemas, nodes starting together, reconnection, rollback,
  multi-node sharing.

PostgreSQL tests run in CI, which provides a PostgreSQL 16 service
(`rust-linux`, with `THEWATCHER_REQUIRE_POSTGRES=1`, so an unreachable service
fails the job instead of skipping). Locally they skip, with a note on stderr
(`SKIPPED: ... THEWATCHER_POSTGRES_TEST_DSN`), unless you set
`THEWATCHER_POSTGRES_TEST_DSN`. There is no default DSN: the tests never guess
a database. Point it at a server and a role that may create schemas in a
database. Tests create and drop their own `tw_test_*` schemas, so they are safe
to re-run on a used database and never touch your data. The DSN may be in
keyword/value form (`host=... dbname=...`) or URI form
(`postgresql://user:password@host:port/db`); a test that needs an extra server
option adds it through libpq's own parser, so both forms work. Point it at a
disposable database anyway: the tests create users, sessions and alerts.

```bash
# one-off: a private cluster, no root or Docker needed
P=/usr/lib/postgresql/16/bin
$P/initdb -D ~/tw-pg/data -U postgres --auth=trust
$P/pg_ctl -D ~/tw-pg/data -o "-p 55432 -k /tmp" -l ~/tw-pg/log start
psql -h 127.0.0.1 -p 55432 -U postgres \
  -c "CREATE USER thewatcher_test WITH PASSWORD 'thewatcher_test';" \
  -c "CREATE DATABASE thewatcher_test OWNER thewatcher_test;"

export THEWATCHER_POSTGRES_TEST_DSN="host=127.0.0.1 port=55432 dbname=thewatcher_test user=thewatcher_test password=thewatcher_test"
cargo test -p thewatcher-server --locked --features postgres --test store_postgres
```

Set `THEWATCHER_REQUIRE_POSTGRES=1` to make an unreachable server a failure
instead of a skip. On a Windows machine with no libpq, `--features
postgres-bundled` compiles libpq from source (without TLS) so the PostgreSQL
code can be built and type-checked; releases never use it.

## Adding A New Collector End To End

Use this checklist when adding a metric family such as GPU, filesystem inode
usage, services, packages, or custom application health.

1. Define the metric shape in `common/metrics.hpp`, `common-rs/thewatcher/src/metrics.rs` and `server-rs/src/json.rs`.

   In `common/metrics.hpp`, add a struct with stable field names, add it to
   `SystemMetrics`, and add `to_cbor` / `from_cbor` specialisations for the
   struct. Agents send metrics to the server as CBOR (the `cbor` helpers live
   in `common/protocol.hpp`), and `SystemMetrics` is encoded as a fixed-length
   positional array. Today `from_cbor<SystemMetrics>` accepts exactly 11
   elements and there is no protocol version negotiation. The server decodes
   agent frames (`server-rs/src/server/data_plane.rs`) and also re-decodes
   stored `metrics_cbor` rows, which are never rewritten
   (`server-rs/src/api/render.rs`, `status_engine.rs`). Changing the exact-length check therefore
   breaks every existing 11-element frame and stored row. A new
   `SystemMetrics` field must keep decoding the previous layouts: the decoder
   must reject arrays shorter than the oldest supported length, read the new
   indices only when present, and default the field otherwise (protocol
   versioning work in #57 and #102 covers the mechanism). Do not add a field
   until the decoder does that, or you accept a coordinated upgrade of server
   and all agents with old stored rows no longer decoding.

   To add the field itself, in `common/metrics.hpp`: (a) in
   `to_cbor<SystemMetrics>`, `push` the new value (build it first, as the
   other members are, and `release()` it into the array) at the
   position you choose and raise `cbor_new_definite_array(11)` to the new
   count (this is the length new agents send); (b) in `from_cbor<SystemMetrics>`,
   append the field at the end (inserting in the middle shifts the indices of
   old frames), and replace the `cbor_array_size(item) != 11` equality check
   with a minimum-length check that still accepts every older count, reading
   `array_get(item, <index>)` for the new field only when
   `cbor_array_size(item)` is large enough and leaving its default otherwise.
   The indices must match in both functions. The REST API serialises the same structs as JSON; add the
   `ToJson` mapping for the new struct, and the new `SystemMetrics` field, in
   `server-rs/src/json.rs` (it reproduces what nlohmann's
   `NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT` mapping produced, key for
   key).

2. Add wire/API compatibility tests.

   Update or add tests that round-trip `SystemMetrics` through CBOR
   (`common_tests/protocol_test.cpp`, and the matching tests under
   `common-rs/thewatcher/tests/`) and check its JSON form in the server's tests. If
   the new metric affects integration behavior, extend
   `server-rs/tests/integration_server_agent.rs`.

3. Implement the collector.

   Add `agent/collectors/<name>_collector.hpp` and `.cpp`. Inherit from
   `thewatcher::agent::Collector` and implement:

   ```cpp
   std::string_view name() const noexcept;
   void update(SystemMetrics& metrics);
   ```

   Keep platform-specific code behind preprocessor guards. The agent should
   still compile on Windows, Linux, and BSD.

   Implement it in the Rust agent as well: add the metric struct and its
   `Wire` codec to `common-rs/thewatcher/src/metrics.rs`, with the same field
   order and the same decoding of older layouts as the C++ codec, and add
   `common-rs/thewatcher/src/collectors/<name>.rs` implementing
   `thewatcher::collectors::Collector`:

   ```rust
   fn name(&self) -> &'static str;
   fn update(&mut self, metrics: &mut SystemMetrics) -> anyhow::Result<()>;
   ```

   Gate platform code with `#[cfg(target_os = "linux")]` and
   `#[cfg(windows)]`; the Rust agent builds only for those two.

4. Register the collector with Meson.

   Update `agent/collectors/meson.build` with the new source and header so
   the static `agent_collectors` library picks them up.

5. Add the collector to the agent runtime.

   Register it in `Agent::Agent()` in `agent/agent.cpp`, and in the Rust
   agent's `CollectorSet` (`agent-rs/src/collector_set.rs`). If it needs runtime
   settings, add those settings to `common/collector_config.hpp`,
   `common/commands.hpp`, the server's `Store` trait and both backends
   (`server-rs/src/store/`), the API (`server-rs/src/api/`),
   `dashboard/src/models.ts`, and the Agents Configure modal. `ConfigUpdate` is the agent-facing carrier for these settings.

6. Update dashboard models and status mapping.

   Update `dashboard/src/models.ts` for the API shape, `dashboard/src/status.ts`
   for health classification, and the matching file under `dashboard/src/pages/`
   or `dashboard/src/components/` if the UI needs new controls or columns. Collector thresholds should be absolute values in the
   same units the collector reports: percentages for CPU, memory, and disks;
   combined megabits per second for network interfaces; exact executable counts
   for process watches.
   If the new collector becomes an alerting indicator, also update
   `server-rs/src/status_engine.rs` and `server-rs/tests/status_engine.rs`.

7. Add tests.

   Add focused collector tests in `agent_tests/` or extend
   `collector_contract_test.cpp`, and the same GIVEN/WHEN/THEN scenarios under
   `common-rs/thewatcher/tests/`. Add dashboard tests when health classification
   changes. Extend `server-rs/tests/integration_server_*.rs` when the new
   metric must be proven through the server API.

8. Update docs.

   Update [Collector Contract](collector-contract.md), [Architecture](architecture.md),
   [Dashboard](dashboard.md), and `CHANGELOG.md`.

9. Run verification.

   ```powershell
   clang-format -i <changed-cpp-files>
   meson test -C builddir-release collector_contract --print-errorlogs
   cargo fmt --all
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   cd dashboard
   npm.cmd run build
   npm.cmd test
   ```

## Adding A New Server Command

1. Add the command enum and payload struct in `common/commands.hpp`.
2. Add an API route in `server-rs/src/api/` that validates input and queues a
   `CommandMessage` (`server-rs/src/api/agent_commands.rs`, and the route table
   in `router.rs`). Add a row to the authorization matrix test
   (`server-rs/tests/api_authorization_matrix.rs`) and
   [Authorization](authorization.md).
3. Handle the command in `Agent::handle_command()` in `agent/agent.cpp`, and
   add it to `CommandType` in `common-rs/thewatcher/src/commands.rs` and to the
   Rust runtime's command handling in `agent-rs/src/runtime.rs`.
4. If the command changes persistent state, update the `Store` trait
   (`server-rs/src/store/mod.rs`), both backends (`sqlite.rs`, `postgres.rs`),
   the dashboard model, and API tests.
5. Add BDD tests and update docs.

## Adding A New REST API Field

1. Add the persistent or computed field in the server model.
2. Serialize it in `agent_to_json()` (`server-rs/src/api/render.rs`) or the
   metric JSON (`server-rs/src/json.rs`).
3. Update `dashboard/src/models.ts`.
4. Update `dashboard/src/status.ts` or the matching file under
   `dashboard/src/pages/` or `dashboard/src/components/` if displayed.
5. Run dashboard build/tests and relevant server tests.

## Third-Party Dependencies

The server and the Rust agent take their dependencies from crates.io, locked in
`Cargo.lock` (every build uses `--locked`; commit the lock file with a
dependency change). The server's own are in `server-rs/Cargo.toml`: hyper and
tokio (REST API), rusqlite with bundled SQLite, `pq-sys` for libpq (optional,
the `postgres` feature), `libsodium-sys-stable`, `zmq`, `serde_json`. libzmq and
libsodium are compiled from source and linked statically; libpq is linked
dynamically ([ADR-0011](adr/0011-the-rust-server-reaches-postgresql-through-libpq.md)).
`common-rs/vendor/zmq-sys` is a patched copy of `zmq-sys` that builds libzmq with
CURVE ([ADR-0009](adr/0009-the-rust-agent-builds-libzmq-with-libsodium.md)).

The C++ agent prefers WrapDB-tracked Meson wraps when they preserve behavior.
Keep custom packagefile overlays only where the project needs custom build
settings (currently libsodium and libzmq, both built with CURVE-enabled static
linkage) or the dependency is not available in WrapDB.

Current dependencies pulled in via `subprojects/*.wrap`:

- `libzmq` (with `subprojects/packagefiles/libzmq` overlay)
- `libsodium` (with `subprojects/packagefiles/libsodium` overlay)
- `libcbor` (with `subprojects/packagefiles/libcbor` overlay providing
  pre-generated headers)
- `cppzmq`, `nlohmann_json`, `catch2-with-main` (WrapDB).

## Rolling Release Pipeline

`.github/workflows/release.yml` publishes the rolling `latest` release on every
push to `main` (see [Rolling Release](releases.md)). The workflow stays thin;
the logic lives in `scripts/release/`:

- `release_tool.py` holds everything testable without a runner: the version
  reader, the Linux build matrix, asset names, nfpm and FreeBSD package
  manifests (the FreeBSD package holds the C++ agent only), checksums and release notes. It uses only the Python standard
  library.
- `release_tool_test.py` covers it in GIVEN / WHEN / THEN style, including the
  safety properties of `release.yml` (read-only token outside the publish job,
  publish only from `main`, no `pull_request_target`). Run it with
  `meson test --suite release`.
- The `*.sh` scripts run inside the distro containers, the FreeBSD VM or the
  publish job. They cannot run on a Windows workstation; a pull request that
  touches `.github/workflows/release.yml`, `packaging/` or `scripts/release/`
  runs the full build on GitHub, without publishing, so they are exercised
  before they reach `main`.
- `packaging/linux/distros.json` is the one place that lists Linux distros.

Write the failing test in `release_tool_test.py` first, then change
`release_tool.py`, and lint workflow edits with `actionlint`.

## Release Checklist

1. Add or update BDD tests.
2. Implement the change.
3. Run focused tests.
4. Run relevant integration tests.
5. Format code: `cargo fmt --all` for Rust, `clang-format` for C++.
6. Update docs.
7. Bump the `version` in `meson.build` (and in `Cargo.toml`, `Cargo.lock`;
   `scripts/check_version_consistency.py` checks them).
8. Add a `CHANGELOG.md` entry.
9. Run final build/test commands for changed components.
