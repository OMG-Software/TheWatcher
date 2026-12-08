# TheWatcher

## Currently under active development.

TheWatcher is a platform agnostic server/endpoint monitoring platform trying to be better than the complex and ugly solutions that are currently out there.

It consists of deployable user-space agents, a ZeroMQ/LibSodium data plane, a
server that stores its data in SQLite or PostgreSQL, and a React dashboard.
The server is written in Rust (`rust/server`, Linux and Windows;
[Rust server](docs/rust-server.md)). The agent has a Rust implementation
(`rust/agent`), which the Linux packages and the Windows installer ship, and a
C++20 implementation (`agent/`), which stays for FreeBSD and other Unix systems
([Rust agent](docs/rust-agent.md)). FreeBSD has the agent only, no server.

Agents initiate all network connections. They enroll with the server, submit
metrics periodically, send heartbeats, and request current runtime config after
each metrics submission. The server receives data, queues commands/config
responses over the existing agent connection, exposes the REST API, and marks
agents offline when `last_seen` exceeds the configured threshold.

## Quick Start

Install [Rust](https://rustup.rs) and build the server and the Rust agent
from a Visual Studio developer PowerShell prompt:

```powershell
.\scripts\setup-build-env.cmd -SkipWsl
cd rust
cargo build --release --locked
```

(On Linux: `./scripts/setup-build-env-linux.sh` then the same `cargo` commands;
add `--features thewatcher-server/postgres` for PostgreSQL support.) The C++
agent, used on FreeBSD and other Unix systems, is built with Meson:
`.\meson-build.cmd` on Windows, or
`meson setup builddir-release --buildtype=release && meson test -C builddir-release --print-errorlogs`
on Linux; on BSD run `./scripts/setup-build-env-bsd.sh` first.

Start the server in foreground mode:

```powershell
.\rust\target\release\TheWatcherServer.exe --config C:\ProgramData\TheWatcher\TheWatcherServer.conf
```

Create or edit the agent config:

```text
THEWATCHER_SERVER=127.0.0.1
```

Start the agent in foreground mode:

```powershell
.\rust\target\release\TheWatcherAgent.exe --config C:\ProgramData\TheWatcher\TheWatcherAgent.conf
```

Run the dashboard during development:

```powershell
cd dashboard
npm.cmd install
npm.cmd run dev
```

Open `http://127.0.0.1:5173`, approve the pending agent on the Pending
Enrollments page, and wait for metrics to arrive. The approved enrollment
response gives the agent the server public key plus a pinned fingerprint, which
the agent writes back to `TheWatcherAgent.conf`.

## Documentation

- [Linux Installation Guide](docs/linux-installation.md): install and configure
  the server and agent on Linux, with systemd units and firewall rules.
- [Windows Installation Guide](docs/windows-installation.md): install and
  configure the server and agent on Windows, with services and firewall rules.
- [Reverse Proxy](docs/reverse-proxy.md): publish the dashboard over HTTPS with
  nginx, Apache httpd, Caddy or IIS, with example configuration.
- [Installation](docs/installation.md): build outputs, install locations,
  Windows service installation, non-Windows supervision.
- [Rolling Release](docs/releases.md): prebuilt Linux and Windows packages
  (and a FreeBSD agent package) published from `main`, how to install and verify them. Installing
  one sets the service up (an agent only needs to be told where its server is).
- [Configuration](docs/configuration.md): every server and agent config option,
  default config paths, generated files, and command-line overrides.
- [Running](docs/running.md): foreground start/stop, service start/stop,
  dashboard startup, enrollment workflow, and health checks.
- [Architecture](docs/architecture.md): server, agent, common protocol,
  dashboard, storage, and command/config data flow.
- [Dashboard](docs/dashboard.md): UI behavior, API contract, and development
  commands.
- [REST API](docs/api.md): every route with its role, request and response
  shapes, error codes, input limits and paging.
- [Threat model](docs/threat-model.md): assets, trust boundaries, threats,
  mitigations and residual risks.
- [High availability](docs/ha-topology.md): topology for running the server
  with PostgreSQL behind a load balancer.
- [Development](docs/development.md): repository layout, build/test targets,
  coding workflow, and how to extend the product end to end.
- [Progress Tracker](docs/01-progress-tracker.md): alpha, beta, and v1
  production release Done/TODO tracking.
- [Rust Server](docs/rust-server.md): the server's crate layout, features
  (PostgreSQL), how to build, test and run it, and where it differs from the
  C++ server it replaced.
- [Rust Agent](docs/rust-agent.md): the Rust implementation of the agent,
  where it ships, how it maps to the C++ agent, how to build and test it, and
  where the two agents differ.
- [Collector Contract](docs/collector-contract.md): how collectors populate
  `SystemMetrics` and what to change when adding a collector.
- [Build Environment](docs/build-environment.md): Windows, Linux, and BSD
  toolchain setup for the Cargo build (server, Rust agent) and the Meson build
  (C++ agent).
- [Logging](docs/logging.md): log file locations and startup diagnostics.
- [Service Installation](docs/service-installation.md): focused Windows service
  command reference.
- [Architecture decisions](docs/adr/index.md): the decisions that would
  otherwise be easy to undo by accident, with the alternatives that were
  rejected and why.

## Main Targets

The server and the Rust agent are built with Cargo:

```powershell
cd rust
cargo build --release --locked
cargo test --workspace --locked
```

The C++ agent is built with Meson:

```powershell
meson compile -C builddir-release TheWatcherAgent
meson test    -C builddir-release --suite thewatcher --print-errorlogs
```

The dashboard is built with npm:

```powershell
cd dashboard
npm.cmd run build
npm.cmd test
```
## Screenshots

![Monitoring](screenshots/monitoring.png "Monitoring")

![Agents](screenshots/agents.png "Agents")

![Alerts](screenshots/alerts.png "Alerts")
