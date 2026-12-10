# ADR-0017: The agent loads libsystemd at runtime to read the journal

Status: Accepted
Date: 2026-12-10

## Context

Log monitors can read the systemd journal on Linux as well as files
(`source: "journal"`, filtered to one unit). The journal's file format is
internal to systemd; the supported ways to read it are libsystemd's
`sd_journal_*` API and the `journalctl` program, which uses that API.

The Rust agent is packaged for many distributions
([ADR-0008](0008-linux-and-windows-packages-ship-the-rust-agent.md)), and some
have no libsystemd: Alpine uses OpenRC, and many containers have no systemd.
The agent must still start and report metrics there.

`cargo deny` (deny.toml) allows only permissive licences. The `systemd` crate,
the usual Rust binding, is LGPL-2.1-or-later, so it is not on the list.

## Decision

- The journal source (`common-rs/thewatcher/src/collectors/log/journal.rs`)
  loads `libsystemd.so.0` with `dlopen` the first time a journal monitor runs,
  looks up the `sd_journal_*` functions it calls with `dlsym`, and keeps them
  for the life of the process. It declares the C signatures itself and calls
  them through `libc`, which the agent already depends on. No crate is added.
- When the library or one of the required functions is missing, journal
  monitors are skipped with a warning naming the reason. File and other
  monitors are not affected.
- `sd_journal_has_runtime_files` and `sd_journal_has_persistent_files`
  (systemd 229 and later) are optional. Without them, a journal the agent's
  user cannot read is not told apart from a quiet one.

## Alternatives considered

- **Link libsystemd (`-lsystemd`, or the `libsystemd-sys` crate).** Simpler
  code, and a missing function would be found at build time. Rejected: the
  agent binary would not start at all where libsystemd is absent, so the
  Alpine package and container use would need a separate build without journal
  support.
- **The `systemd` crate.** Safe wrappers already written. Rejected: its
  licence (LGPL) is not allowed by deny.toml, and it links libsystemd anyway
  (see above).
- **Run `journalctl --follow --output=json` as a child process.** No FFI and
  no `unsafe`. Rejected: it adds a long-lived child process per monitor for the
  agent to supervise and restart, a JSON parser, and non-blocking pipe reads on
  the collection thread, which polls and must not block. `journalctl` is also
  missing in the same places libsystemd is.
- **Read the journal files directly.** No dependency at all. Rejected: the
  format is systemd's internal format, and keeping up with it (compression,
  compact mode, sealing) would be a reimplementation of libsystemd.

## Consequences

- The journal code is `unsafe` FFI. Each call goes through one small wrapper
  with a `SAFETY` comment, and the declared signatures must match
  sd-journal(3). A wrong signature is not caught by the compiler.
- An `sd_journal` may only be used by the thread that opened it. The log
  collector is owned by the collection thread (issue #87), which opens, reads
  and closes every journal. The handle wrapper is marked `Send` only because
  `Collector: Send`, and it checks the thread in debug builds.
- A statically linked musl build cannot `dlopen`, so journal monitors are
  skipped there. That build is for systems without systemd anyway.
- Revisit if the agent needs journal features that are hard to declare by
  hand, or if a permissively licensed binding that loads at runtime appears.
