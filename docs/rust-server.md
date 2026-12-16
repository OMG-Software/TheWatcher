# Rust Server

`TheWatcherServer` is written in Rust. It replaced the C++ server as a direct
replacement: an operator, a package script, an agent or the dashboard sees no
change.

- The binary is still `TheWatcherServer` (`TheWatcherServer.exe` on Windows) and
  is installed in the same place.
- It reads and writes the same `TheWatcherServer.conf`, with the same keys,
  defaults, ranges and error messages ([Configuration](configuration.md)).
- It takes the same command line (`--config`, `--log-level`, `--genkey`,
  `--init-config`, `--db-path`, `--service`, `--service-name`,
  `--install-service`, `--uninstall-service`, `--version`, `--help`; see
  [Running](running.md)) and exits with the same status codes. 0.13.0 adds
  `--print-enrollment-token`, which prints the global tenant's enrollment
  token ([Configuration](configuration.md#server-cli-options)).
- On Windows it registers the same service, under the same name, with the same
  arguments ([Service Installation](service-installation.md)).
- The REST API was the same: paths, JSON, status codes, error messages, roles
  and group scoping. Release 0.13.0 then replaced the roles and agent groups
  with tenants and three built-in groups in each
  ([ADR-0018](adr/0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md),
  [ADR-0019](adr/0019-permissions-come-from-three-built-in-groups-in-each-tenant.md))
  and usernames with email addresses
  ([ADR-0020](adr/0020-users-sign-in-with-an-email-address.md)); see
  [REST API](api.md) and [Authorization](authorization.md).
- The SQLite and PostgreSQL schemas were the same, so a C++ server's database
  opened unchanged. From 0.13.0 the server starts from an empty database and
  refuses one an earlier release made
  ([ADR-0023](adr/0023-the-multi-tenant-release-starts-from-an-empty-database.md)).
- The wire protocol (CBOR frames, protocol version 2) and the CURVE and ZAP
  rules agents are admitted by are the same, so every agent, Rust or C++, keeps
  working and keeps its approval.

Why it was rewritten, and why it supports fewer platforms than the C++ server,
is in
[ADR-0010](adr/0010-the-server-is-written-in-rust-for-linux-and-windows.md).

## Where it runs

| Platform | Server |
| --- | --- |
| Linux (deb, rpm, Arch, Alpine packages) | Rust server, with PostgreSQL support |
| Windows (Inno Setup installer) | Rust server, SQLite only |
| FreeBSD and other Unix systems | none |

The server builds only for Linux and Windows. FreeBSD has the C++ agent and no
server: run the server on Linux or Windows and monitor FreeBSD hosts with the
agent. A FreeBSD host that ran the C++ server needs it moved to Linux or Windows
before upgrading; its agents keep working against the new server.

## Layout

The server is the `thewatcher-server` package in `server-rs/`, a member of the
Cargo workspace whose `Cargo.toml` is at the repository root. What it shares
with the agent is in `common-rs/` (see also [Rust agent](rust-agent.md#layout)):

```text
server-rs/          thewatcher-server: the library thewatcher_server and the
                    binary TheWatcherServer (src/main.rs).
  src/app.rs          entry point: run modes, logging, signals, service mode
  src/cli.rs          command line, usage and version text
  src/config.rs       TheWatcherServer.conf (src/config/private_directory.rs)
  src/server/         the ZeroMQ loop: enrollment, data plane, command dispatch
  src/zap.rs          the ZAP handler binding CURVE keys to agent ids
  src/api/            the REST API: HTTP server, router, request and response,
                      route groups
  src/store/          the Store trait; sqlite.rs and postgres.rs backends
  src/status_engine.rs, alert_pipeline.rs, offline_alerts.rs,
  notification_worker.rs, webhook.rs, report_generator.rs, runbook.rs,
  retention.rs, command_ack.rs
  src/validation.rs, json.rs, view_config.rs, indicators.rs, agent_id.rs
  src/sodium.rs       libsodium FFI: password hashes, SHA-256, random bytes,
                      constant-time compare (ADR-0012)
  src/session_token.rs
  tests/              unit, integration and end-to-end tests
common-rs/          Shared with the agent:
  thewatcher/         Library: protocol and CBOR (including the lossy decoder
                      the server uses), crypto, text safety, metrics, collector
                      config, limits, logging, secure files.
  host/               thewatcher-host: signals, the Windows service, service
                      definitions, ZeroMQ socket settings.
  vendor/zmq-sys/     the patched zmq-sys that builds libzmq with CURVE
```

How the threads and the runtime fit together is in
[Architecture](architecture.md#server-threading). The REST API runs on hyper 1
and tokio; its handlers are synchronous and run on a bounded blocking pool
(`4 * max(8, cores - 1)` threads). The HTTP behaviour keeps cpp-httplib 0.63's
limits, which the C++ server used: 5 second read, write and keep-alive timeouts,
100 requests per connection, an 8192-byte request line (`414`) and header lines,
at most 100 headers (101 to 200 are `400` and close; above 200, hyper refuses
the head with `431` before reading it, see
[Differences](#differences-from-the-c-server)), no `Server` header, and
`Connection: close` on errors ([REST API](api.md#requests-and-responses)). It is
tighter than httplib in two places
([ADR-0013](adr/0013-the-rust-servers-rest-api-runs-on-hyper-with-cpp-httplibs-limits.md)):
a body is at most 1 MiB (`413`; httplib allowed 100 MiB) and must arrive within
30 seconds (`408`), and it serves at most as many connections at once as it has
worker threads, where hyper alone would accept any number.

Passwords are hashed with libsodium's `crypto_pwhash_str`, and session tokens and
SHA-256 digests come from libsodium too, called through FFI exactly as the C++
server did, so existing hashes verify ([ADR-0012](adr/0012-the-rust-server-uses-libsodium-for-passwords-hashes-and-tokens.md)).
The webhook client is a plain `http://` client on `std::net` that follows no
redirects, as the C++ client was.

## Building and testing

Toolchain setup, system packages and the CI jobs are in
[Build Environment](build-environment.md#rust-server-and-agent). In short, from
the repository root:

```powershell
cargo build --release --locked      # target\release\TheWatcherServer.exe
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

The release workflow builds the packaged server with the toolchain pinned by
`RUST_VERSION` ([Rolling Release](releases.md)).

Tests are written GIVEN/WHEN/THEN, one behaviour each, named
`given_<state>_when_<action>_then_<outcome>`. They port the scenarios of the
C++ server's tests, which are removed. Tests that need a whole server start one
in the test process through `tests/support/server_fixture.rs` on OS-assigned
ports, and an Argon2 password hash costs real time, so the login timing
scenarios have a test binary of their own (`tests/login_timing.rs`) and measure
one at a time.

Run one test file with `cargo test -p thewatcher-server --test store_users
--locked`.

### PostgreSQL

PostgreSQL storage (`DB_TYPE=postgres`) is behind the cargo feature `postgres`.
The store calls libpq directly through `pq-sys`, so `POSTGRES_DSN` reaches libpq
unchanged and keeps every libpq feature (`sslmode=verify-full`, `sslrootcert`,
client certificates, password and service files)
([ADR-0011](adr/0011-the-rust-server-reaches-postgresql-through-libpq.md)).

| Feature | Meaning |
| --- | --- |
| (none) | SQLite only. `DB_TYPE=postgres` stops at startup with `Unsupported db_type: postgres`; `--version` prints `PostgreSQL support: disabled`. The Windows build. |
| `postgres` | PostgreSQL through the system libpq, linked dynamically. Needs libpq's development files at build time (`libpq-dev`, `libpq-devel`) and libpq at run time. The Linux releases. |
| `postgres-bundled` | As `postgres`, with libpq compiled from source and without TLS, for a machine with no libpq (development on Windows). For local compile checks; never used for releases. |

Enable a feature through the workspace, for example
`cargo test --workspace --locked --features thewatcher-server/postgres`.

The PostgreSQL tests run in CI only: `rust-linux` has a PostgreSQL 16 service
and sets `THEWATCHER_REQUIRE_POSTGRES=1`, which turns an unreachable server into
a failure. Locally the tests skip, with a note on stderr, unless
`THEWATCHER_POSTGRES_TEST_DSN` names a database; there is no default DSN. Every
test works in its own `tw_test_*` schema. See
[Development](development.md#postgresql-tests) for setting up a private cluster.

### End-to-end tests

Two end-to-end tests start real binaries. Both are `#[ignore]`d in a plain
`cargo test`, and fail rather than pass if run with `--ignored` without their
binary, so a skipped test never looks like a pass. CI runs both.

- **Rust agent against the Rust server**
  (`agent-rs/tests/e2e_server.rs`), run with `THEWATCHER_SERVER_BIN` set to
  the server binary ([Rust agent](rust-agent.md#testing)). `rust-linux` and
  `rust-windows` run it.
- **C++ agent against the Rust server**
  (`server-rs/tests/e2e_cpp_agent.rs`): the server runs in the test process
  and the Meson-built C++ agent is started from `THEWATCHER_CPP_AGENT_BIN`. It
  checks enrollment, approval through the REST API, metrics, the saved key pin
  and a disconnect. The `cpp-agent-e2e` CI job runs it on the agent the `Linux`
  job built, which keeps the FreeBSD agent's protocol covered:

  ```bash
  THEWATCHER_CPP_AGENT_BIN=/path/to/builddir-release/agent/TheWatcherAgent \
    cargo test -p thewatcher-server --test e2e_cpp_agent --locked -- --ignored --nocapture
  ```

  Like the agent's test, it works under `%ProgramData%` on Windows (the agent
  refuses a config directory other accounts can change) and under the temp
  directory elsewhere; `THEWATCHER_E2E_DIR` picks another base directory.

## Running

Run it as in [Running](running.md): the foreground binary with
`--config <path>`, or the service. `--init-config` creates a first config (a
CURVE keypair and `API_HOST=127.0.0.1`; no enrollment token, as each tenant's is
in the database) and leaves an existing one alone. `--print-enrollment-token`
prints the global tenant's token and exits; it needs a database a server has
started on.

```bash
./target/release/TheWatcherServer --init-config --config /tmp/tw/TheWatcherServer.conf
./target/release/TheWatcherServer --config /tmp/tw/TheWatcherServer.conf
```

The server refuses a config directory whose parent directories other accounts
can change, so use a private directory (`C:\ProgramData\TheWatcher` on Windows).

## Differences from the C++ server

The Rust server does what the C++ server did wherever that was deliberate. The
differences below are the ones a user can see. Anything else that differs is a
bug.

- **Enrollment length checks.** The hostname and platform lengths are checked
  after invalid UTF-8 has been replaced with U+FFFD, not before. A name whose
  invalid bytes only fit the limit before replacement is refused instead of
  stored over the limit.
- **Store reads and NUL bytes.** A store read that fails is reported as an
  error (a `500` from the API) where the C++ server took it for "no rows", and
  a value with an interior NUL byte is refused instead of being cut short at
  the NUL. Text an agent sends (a log match's line or path, a status message)
  is the exception: a NUL in it is stored as U+FFFD, as an invalid UTF-8 byte
  is, so a binary log line still raises its alert and keeps the text after the
  NUL. PostgreSQL cannot store a NUL, and the C++ server kept the text up to
  it.
- **Command-line arguments that are not valid Unicode.** An argument that is
  not valid UTF-8 (on Windows, UTF-16 with an unpaired surrogate) is refused
  with `Argument is not valid Unicode: ...` and exit status 1. The C++ server
  took the bytes as they were; the Rust server keeps its config and database
  paths as text, so it refuses such an argument rather than change it into a
  different path. Each argument is read when the parser reaches it, so
  `--help` and `--version` still act when such an argument comes after them.
  The Rust agent does the same.
- **Config files that are not UTF-8.** A config file with a byte that is not
  valid UTF-8 is refused with an error naming the file and the byte's
  position. The C++ server and agent took the bytes as they were; read as text
  with the byte replaced, a `DB_PATH` would name a different file, and the
  server would open a new, empty database. The Rust agent does the same.
- **Deeply nested JSON.** A malformed request body gets nlohmann/json's error
  message word for word, a NUL byte after a document ends it, and a number too
  large for a double is the same `out_of_range.406` error, all as the C++
  server answered. A document nested 128 levels deep or more is refused with
  `400`; nlohmann had no limit. The limit keeps a request from overflowing a
  thread's stack, which would abort the whole server: working on a JSON value
  in Rust recurses once per level. No API body comes near it.
- **Very large request heads.** A request with more than 200 headers, or a
  head larger than cpp-httplib ever accepted, is answered `431` where the C++
  server answered `400` ([ADR-0013](adr/0013-the-rust-servers-rest-api-runs-on-hyper-with-cpp-httplibs-limits.md)).
  Within those bounds the `400`, `413` and `414` limits are the same.
- **Scheduled report ties.** The report's top-5 agents are ordered by age, and
  ties are ordered by agent id. The C++ server left ties in an unspecified order.
- **The `agents.operator_disconnected` setting at startup.** A malformed
  stored value is treated as empty (no operator-disconnected agents), as
  before, but a store error reading it stops the server from starting: the C++
  server treated that as empty too, and then raised offline alerts for agents
  an operator had disconnected on purpose.
- **The first admin password.** A new database gives `thewatcher` a generated
  password instead of the published `look_at_me`. The installers show it at the
  end of a first install, and it stays in `initial-admin-password.txt` beside
  the config until it is changed
  ([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)).
  Neither it nor `look_at_me` opens a session: a login with either is answered
  `403` with `password_change_required` until it is sent again with
  `new_password`, which replaces it
  ([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)). The C++ server
  signed in with `look_at_me`. The record of the generated password is a server
  setting, so the schema is unchanged and the C++ server can still open the
  database. `--init-config` writes the password before the config, so when it
  fails it leaves neither, and the next install tries both again.
- **New passwords.** A password being chosen (at sign-in with `new_password`,
  for a new user, or as a change) must have at least 15 characters, must not
  be `look_at_me` and must not be the password it replaces, or it is refused
  with `400`. The C++ server took any password of 1 to 256 bytes. Existing
  passwords still sign in
  ([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)).
- **Login throttle.** An IPv6 client is counted by its /64 network, not by its
  address, in the per-address and per-address-and-account limits: one host can
  use any address in its /64. The audit log still names the full address. The
  C++ server counted each address.
- **Whole numbers.** Retention days must be a whole number: a fraction is
  `400`, and a value beyond 32 bits is out of range. nlohmann's conversion, which the C++ server used,
  turned `1.9` into 1 and `4294967297` into 1, a one-day retention.
- **Enrollment queue.** Each connection to the enrollment port may have 4
  messages waiting to be read; libzmq's default of 1000, at up to 64 KiB each,
  let any host that reached the port queue about 64 MB. libzmq stops reading a
  connection whose queue is full, so a client that sends one request at a time,
  as the agent does, never notices.
- **Request checks.** `POST /api/login` from another origin is refused with
  `403`, as every other unsafe request was; the session cookie is found by its
  exact name, where the C++ server took any cookie whose name ended in
  `tw_session`; a request with two `Content-Type` headers is `415`; stored text
  with a NUL character is `400` instead of being cut short, as is a runbook's
  `agent_id` with one, and a path segment with an encoded NUL (`%00`) matches
  no route (`404`) instead of reaching the store; silence and runbook
  indicators may be 256 bytes, not 64; and a runbook URL whose bracketed host
  is not a valid IPv6 address is refused ([REST API](api.md#requests-and-responses)).
- **All-or-nothing changes.** `PUT /api/settings` (and `PUT /api/control/settings`) checks every field before it
  stores any, in one transaction, and a user is created with its group in one
  transaction; the C++ server could keep the first fields of a rejected request
  or a user without its groups. Approving, deleting and configuring agents and
  changing views take one lock for the whole check-and-write, so two requests
  can no longer bind one CURVE key to two agents or undo each other's changes.
  Every change of access takes that lock too (a user's group membership,
  creating, disabling, enabling or deleting a user, a password change, an
  agent's deletion), and so does every route that checks the caller's access
  and then writes: it checks the caller's level and tenant again under the
  lock, so nothing is written on access revoked while the request waited. That
  covers views, an agent's settings, thresholds, description and runbook,
  rejecting an agent, commands, pausing, resuming and maintenance,
  acknowledging and archiving alerts (one by one or in bulk), silences,
  maintenance windows, runbook links, settings, group membership and users,
  and a change to another user by an admin who has just left the admin
  group. (A self-service
  password change is stored only while its session is still live, checked in
  the same store statement.) An agent deleted while a change to it waited is
  `404`, and a silence whose `until_ms` passed while it waited is
  `400`, not stored already over. An interval or process limit change also
  admits its command again under the lock, so an agent that went offline
  meanwhile gets `409` with nothing stored, and routes expire only under it,
  so an admitted command is sent before its agent's route can expire.
  Entering maintenance sets the flag and clears the agent's active alerts in
  one transaction; a status transition is stored with the alert it raises in
  one transaction, so a failed alert is raised again by the next reading
  instead of being lost; marking indicators Blue for maintenance is retried
  until it works; and SQLite creates the default admin in one transaction, as
  PostgreSQL did. Once an alert is stored, a failure preparing its webhook is
  logged and loses only the webhook: the C++ server reported the stored alert
  as failed.
- **Out-of-range readings.** An interface's received and sent rates are added
  without wrapping, so two rates whose sum overflows 64 bits are red, not near
  zero; a stored confirmation count at its maximum stays there instead of
  overflowing; and a `process_readings` near the 32-bit maximum no longer
  overflows working out the Amber threshold.
- **PostgreSQL BYTEA.** Metrics are read whichever `bytea_output` the server
  uses: libpq's `PQunescapeBytea` decodes the hex and the escape form. The C++
  server decoded only the hex form, the default.
- **Routes of silent agents.** With offline detection off
  (`offline_after_seconds` 0 or less), an agent's command route still expires
  once it has sent nothing for three heartbeat intervals, so commands for it
  are refused with `409`. The C++ server kept such a route until a send to it
  failed, and accepted the commands. Routes also expire when the offline scan
  fails or the settings cannot be read, with the setting last read, where the
  C++ server skipped the expiry for that second. A heartbeat interval changed
  while the agent is silent counts from the next second, and a heartbeat of
  0 or less counts as 1 s, so no route times out in under three seconds.
- **Webhook host names.** Every address a webhook's host name resolves to is
  checked against the ranges refused in literal URLs, and the restricted ones
  are dropped before connecting, so a name pointing at loopback, a private
  network or `169.254.169.254` is not sent to (a warning names the host). The
  C++ server checked only how the host was written
  ([ADR-0015](adr/0015-webhooks-never-reach-restricted-addresses-by-name.md)).
- **Webhook timeouts.** One deadline covers the whole delivery: name
  resolution, connecting, sending the request and reading the status line. The
  C++ server waited for the resolver without a limit, gave each resolved
  address the whole timeout, and applied the timeout again to each read, so a
  receiver answering one byte at a time held the delivery thread. A lookup the delivery stopped
  waiting for keeps its thread until the resolver answers, and at most 4 run
  at once: while 4 are still waiting, a webhook to a host name fails at once
  with a warning.
- **Logs.** Webhook URLs in log lines are masked to their scheme and host, as
  the API shows them to non-admins, and a `PASSWORD=` in a connection string,
  or a URI whose scheme is in capitals, is redacted. Every entry is one line: a
  line break or other control character in a message is written as an escape
  (`\n`, `\u{1b}`), and the logins, silence indicators and request paths in
  log lines are quoted, so text a client chose cannot pass for an entry or
  field of its own, such as a forged `AUDIT` line. The C++ server wrote them as
  they were. The agent's log does the same.
- **Log file.** If the log file cannot be opened the server says so on the
  console and keeps running; the C++ server was silent.
- **No FreeBSD (or other Unix) build.** See [Where it runs](#where-it-runs).

## Changing the server

A change to the REST API, the store or the wire protocol is made in the Rust
server. A change to the wire protocol or to the agent config format is also
made in the C++ agent and `common/` (see
[Rust agent](rust-agent.md#changing-the-agent)). The steps for a new collector
or command are in [Development](development.md).
