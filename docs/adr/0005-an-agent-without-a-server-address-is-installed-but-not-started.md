# ADR-0005: An agent without a server address is installed but not started

Status: Accepted
Date: 2026-12-01

## Context

An agent has to know where its server is, and an installer cannot know that. The
agent's built-in default is `127.0.0.1`: if there is no config file when it starts,
it creates one that points at the local machine, generates its identity, and runs.
That agent looks configured, reports to nothing useful, and enrolls as a pending
agent with whatever happens to listen on port 5556 locally.

The Linux package managers differ in what an install script can ask or receive:
`apt` could prompt through debconf, `dnf`, `apk` and `pacman` cannot, a package may
be installed inside an image build with nobody to ask, and some managers do not pass
the environment on to the scripts. `pkg` on FreeBSD may not either. The Windows
installer is interactive unless run silent.

## Decision

- The agent's server address and enrollment token come from, in this order, an
  existing config; the environment (`THEWATCHER_SERVER`, `ENROLLMENT_TOKEN`) on
  Linux and FreeBSD; the wizard page, or `/SERVER=` and the `ENROLLMENT_TOKEN`
  environment variable, on Windows. The token is never a Windows switch: Setup's
  `/LOG=` writes its whole command line to the log, which would put the token in a
  file (checked: the switch's value appears in the log's `Setup command line`).
- With none of them, the agent is **installed and enabled but not started**, and
  the install says in one message how to finish. Running the setup again with the
  address finishes it. It is safe to repeat.
- A config that is missing keeps the service from starting at all: a systemd
  `ConditionPathExists`, an OpenRC `start_pre`, an rc.d `required_files`, and on
  Windows a manual start type until a config exists. Without that, the next boot
  would start the agent and create the default config this record is avoiding.
  OpenRC uses `start_pre` and not `required_files` because openrc-run checks
  `required_files` for every command, so `rc-service stop` would fail on an agent
  whose config was removed; rc.subr on FreeBSD checks it for `start` only.
- `TheWatcherAgent --init-config` requires `--server-host` and refuses to guess.

## Alternatives considered

- **Let the agent default to `127.0.0.1`.** Nothing to ask and nothing to fail,
  and the service is always running. Rejected: it produces an agent that looks
  fine and monitors nothing, and nothing reports the mistake.
- **Fail the install without an address.** The mistake cannot be made. Rejected:
  it breaks image builds and unattended installs, and for the package managers that
  do not hand the environment on it would fail even when the address was given.
- **Prompt during the install on every platform.** Only `apt` and the Windows
  wizard can, so the behaviour would differ per platform and an unattended install
  would still need the other path.
- **Require the config to exist before installing.** Supported (an existing config
  is used as it is), but it cannot be the only way: it asks the administrator to
  know the file format before the first install.

## Consequences

- An unconfigured agent needs one more command, and the message printed by the
  install, and the installation guide, show it.
- A Windows agent that was installed without an address and is later configured by
  running the installer again with `/SERVER=` is switched back to automatic start
  and started, because that run creates the config.
- The agent's `--init-config` is stricter than the server's. That is deliberate.
  The server can create a useful config from nothing and the agent cannot.
