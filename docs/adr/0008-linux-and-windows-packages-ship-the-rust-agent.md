# ADR-0008: Linux and Windows packages ship the Rust agent

Status: Accepted
Date: 2026-12-08

## Context

Until 0.11.0 there was one agent, written in C++20 and built with Meson, on every
platform the project supports (Linux, Windows, FreeBSD). The project owner wants
a Rust agent for the platforms that run most servers, Linux and Windows, where a
Rust toolchain is easy to get. Older and less common Unix systems cannot be
expected to have one, and their users still need an agent.

Both agents talk to the same C++ server, so the Rust agent has to speak the same
wire protocol (CBOR frames over ZeroMQ, CURVE encrypted, BLAKE2b key pinning),
read and write the same `TheWatcherAgent.conf`, and accept the same command
line, because the package scripts and the Windows installer call it
(`--init-config`, `--install-service`, ...).

On 2026-12-08 the project owner decided, when asked:

- the Linux packages and the Windows installer ship the Rust agent;
- the first Rust agent has full parity with the C++ agent;
- the Rust agent is built with Cargo, in its own CI jobs, not through Meson.

## Decision

- The Rust agent lives in `agent-rs/`, a Cargo workspace: the `thewatcher`
  library and the `thewatcher-agent` package, whose binary is `TheWatcherAgent`.
  It builds and runs on Linux and Windows only; on any other target the library
  stops the build with a `compile_error!` that points at `agent/`.
- The Linux packages (deb, rpm, Arch, Alpine) and the Windows agent installer
  contain the Rust `TheWatcherAgent`. It has the C++ agent's name, command line,
  exit codes, config file, log file and service definition, so the package
  scripts, the systemd and OpenRC units and the installer are unchanged.
- The FreeBSD package and every source build with Meson keep the C++ agent. The
  C++ agent stays in the Meson build on every platform, keeps its tests, and is
  still maintained.
- The wire protocol and the config file format stay defined by the C++ code in
  `common/` and `agent/`. A change to either is made in both agents in the same
  change.

## Alternatives considered

- **Replace the C++ agent everywhere.** One agent to maintain, which is
  attractive. Rejected: FreeBSD and the older Unix systems the project wants to
  keep supporting cannot be assumed to have a Rust toolchain, and the owner wants
  the C++ agent kept for them.
- **Ship both agents in the Linux and Windows packages, C++ by default.** It
  would let users fall back without reinstalling. Rejected by the owner: the Rust
  agent replaces the C++ one there, and two binaries with one config and one
  service would double what has to be tested in every package.
- **Build the Rust agent through Meson** (a `custom_target` that runs Cargo). One
  build command for everything. Rejected by the owner: it would make Cargo a
  requirement wherever Meson runs, including on the platforms the C++ agent is
  kept for, and Cargo already manages the Rust dependencies.
- **Build the Rust agent gradually** (core first, process and log collectors and
  the Windows service later). Smaller first change. Rejected: the packages switch
  to the Rust agent, so it has to do everything the C++ agent did.

## Consequences

- Two implementations of one protocol and one config format. Every protocol or
  config change now touches `common/` or `agent/` *and* `agent-rs/`; a change to
  one alone breaks the other agent against the same server. The end-to-end test
  that runs the Rust agent against the C++ server is what catches a mismatch.
- Bug reports need the agent's platform to know which implementation to look
  at: FreeBSD (and Meson source builds) run C++, Linux and Windows packages run
  Rust.
- Building the Linux and Windows packages needs a Rust toolchain as well as the
  C++ one; see [Build Environment](../build-environment.md).
- Revisit if Rust becomes practical on the remaining platforms, or if keeping
  two agents in step costs more than the platforms they serve.
