# Progress Tracker

This document is the release progress source of truth for TheWatcher. Task-level
implementation plans remain in `plans/`; they are retained as work history, not
as milestone trackers.

## Consolidation Notes

- No previous release progress tracker existed in `docs/`.
- Current Done items are consolidated from `README.md`, `docs/architecture.md`,
  `docs/dashboard.md`, `docs/collector-contract.md`, `docs/development.md`, and
  `CHANGELOG.md`.
- Keep future release planning updates in this file instead of adding separate
  roadmap, TODO, or milestone tracker documents.

## Alpha

Status: in progress.

### Done

- C++20 Meson project foundation is in place with static first-party targets
  for the C++ agent.
- ZeroMQ, libsodium, libcbor, nlohmann-json, cppzmq, and Catch2 are managed
  through Meson subprojects or package overlays (the C++ agent's
  dependencies; the Rust build takes its own from `rust/Cargo.lock`).
- Agent enrollment exists with generated agent identity, CURVE keys, server
  public-key pinning, and approved/rejected enrollment states.
- Agent-to-server data flow exists for heartbeats, metrics, config requests,
  config updates, operator commands, and command acknowledgements.
- User-space agent collectors report CPU, memory, disk, process, and network
  metrics while preserving cross-platform build expectations.
- Server persistence covers agents, metric snapshots, users, groups, sessions,
  status history, alerts, settings, views, runbooks, and collector
  configuration.
- REST API coverage exists for sessions, agents, pending enrollments, metrics,
  groups, users, alerts, views, runbooks, maintenance, and operator commands.
- Dashboard operator workflows exist for monitoring, agent enrollment,
  per-agent configuration, alerts, user/group access control, views, runbooks,
  maintenance, and agent commands.
- Windows service installation commands and foreground running workflows are
  documented.
- Windows, Linux, and BSD build-environment setup documentation exists.
- Threat model, architecture, dashboard, collector contract, installation,
  configuration, running, logging, service installation, and development docs
  exist.
- A rolling `latest` release is published on every push to `main`: native
  packages for the major Linux distros (x86_64 and aarch64), a FreeBSD agent
  `.pkg`, and separate Windows server and agent installers, so Linux and
  Windows have one server package and one agent package (see
  [Rolling Release](releases.md)).
- An architecture decision record register (`docs/adr/`) holds the decisions
  that would otherwise be easy to undo by accident; see [the index](adr/index.md).
- A Rust implementation of the agent (`rust/`) has full parity with the
  C++ agent (enrollment and key pinning, the CURVE data plane, commands and
  config updates, the outbox, all six collectors, `--init-config`, the Windows
  service) and is what the Linux packages and the Windows installer ship. The
  C++ agent stays for FreeBSD and other Unix systems (docs/rust-agent.md).
- The server is rewritten in Rust (`rust/server`, docs/rust-server.md) as a
  direct replacement: the same binary `TheWatcherServer`, config
  `TheWatcherServer.conf`, command line and exit codes, REST API, SQLite and
  PostgreSQL schemas, wire protocol, CURVE/ZAP rules and Windows service. The
  Linux packages and the Windows installer ship it. It supports Linux and
  Windows only, so FreeBSD has the C++ agent and no server; PostgreSQL support
  is the `postgres` cargo feature (Linux releases), and the PostgreSQL tests run
  in CI. The C++ server and its tests are removed, and the C++ agent is tested
  against the Rust server in CI
  ([ADR-0010](adr/0010-the-server-is-written-in-rust-for-linux-and-windows.md),
  [ADR-0011](adr/0011-the-rust-server-reaches-postgresql-through-libpq.md),
  [ADR-0012](adr/0012-the-rust-server-uses-libsodium-for-passwords-hashes-and-tokens.md)).
- Installing a package or installer sets the service up with no manual steps:
  service user, config (`--init-config`: CURVE keys, loopback API, generated
  enrollment token), systemd unit, OpenRC script, rc.d script or Windows
  service, enabled and started, with the agent ports opened in a running Linux
  firewall or the Windows firewall (see [Installation](installation.md)).

### TODO

- Confirm the first runs of the rolling release workflow on GitHub (container
  builds, nfpm packaging, FreeBSD `pkg create`, publish) and fix what they
  turn up; the container and VM steps cannot run on a developer workstation.
- Confirm the first CI runs of the service setup (the distro container smoke
  tests, the FreeBSD VM smoke test and the Windows install step). The Windows
  installer script compiles with Inno Setup 6.7.4 and 7.1.1, but what the
  installers do when run is only exercised in CI.
- Sign the packages and `SHA256SUMS`.
- Add a repeatable alpha smoke-test checklist that covers server startup, agent
  enrollment, metrics submission, dashboard login, alert creation, and command
  dispatch.
- Define alpha exit criteria for supported operating systems, required test
  suites, and manual verification.
- Decide the minimum supported dashboard deployment path for alpha demos.
- Review current docs for operator-facing gaps before declaring alpha complete.
- Triage known issues into alpha blockers, beta backlog, or post-v1 backlog.

## Beta

Status: planned.

### Done

- Cross-platform build scripts and documentation already cover Windows, Linux,
  and BSD setup paths.
- CI artifact changelog entries indicate archived build output links for Linux,
  Windows, and FreeBSD builds.
- Production dashboard bundles can be built with Vite, although the server
  does not serve them yet.
- High-availability topology documentation exists as a planning foundation.

### TODO

- Validate the PostgreSQL store (`PostgresStore`) against the SQLite store
  behaviour. It is implemented and selectable with `DB_TYPE=postgres`, but it
  is only built when libpq is available (the `postgres` cargo feature) and has
  less test coverage.
- Provide a supported production dashboard hosting model through the server.
  Reverse-proxy guidance is documented in [Reverse Proxy](reverse-proxy.md).
- Add upgrade, downgrade, backup, and restore procedures for server data.
- Define retention and cleanup policy for metrics, status history, alerts, and
  sessions.
- Add operator audit logging for sensitive actions such as login, enrollment,
  user management, group changes, maintenance, and delete operations.
- Run load and soak testing for agent count, metric volume, alert volume, and
  dashboard polling.
- Package or script repeatable install/uninstall flows for all target
  platforms.
- Finalize notification/webhook production behavior and failure handling.

## V1 Production Release

Status: planned.

### Done

- Security baseline work exists for browser security headers, authenticated
  origin checks, webhook URL validation, config input bounds, CURVE key use, and
  server-key fingerprint pinning.
- Operator documentation covers installation, configuration, running, logging,
  service installation, architecture, dashboard behavior, development workflow,
  collector contracts, and threat modeling.
- Release checklist guidance exists in `docs/development.md`.

### TODO

- Freeze the v1 API, protocol, database schema migration, and dashboard
  compatibility contracts.
- Publish signed release artifacts with checksums and reproducible build notes.
- Document production hardening for TLS termination, secret storage, firewall
  rules, service accounts, file permissions, backups, and key rotation.
- Complete disaster recovery runbooks, including restore testing and operator
  acceptance criteria.
- Define support policy, version lifecycle, upgrade cadence, and rollback
  expectations.
- Confirm performance targets for supported agent counts, polling intervals,
  alert latency, dashboard response time, and storage growth.
- Complete final accessibility, usability, and browser compatibility passes for
  the dashboard.
- Run final release-candidate verification across Windows, Linux, and BSD.
