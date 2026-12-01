# ADR-0002: Packages and installers set the service up, using `--init-config`

Status: Accepted
Date: 2026-12-01

## Context

Until 0.10.3 the Linux and FreeBSD packages installed only the binaries and the
dashboard bundle, and the Windows installers registered a service they did not
start and created no agent config. The installation guides filled the gap with
manual steps: create a service user and directories, start the server for a few
seconds so that it writes its own config, edit that config, write a service unit,
enable it, open the firewall. That defeats the point of shipping installers.

Two facts about the server constrain how a config can be created:

- A server config with no CURVE key pair makes the server run **without
  encryption** on the agent data port. A config written by hand or by a script
  that forgets the keys is therefore not a harmless mistake.
- The server refuses a config directory that another user could replace. It
  accepts one owned by root or by the user it runs as (`common/secure_file.cpp`),
  so root cannot run it against a directory the service user already owns.

## Decision

- `TheWatcherServer --init-config` and `TheWatcherAgent --init-config` create the
  first config and exit. They never read or change a config that exists, and
  succeed either way, so a package can run them on every upgrade. Nothing is
  written when a value is refused. The server's config has a generated key pair,
  the secure defaults of [ADR-0003](0003-a-fresh-install-is-closed-by-default.md)
  and, with `--db-path`, a database outside the config directory. The agent's
  needs `--server-host` ([ADR-0005](0005-an-agent-without-a-server-address-is-installed-but-not-started.md)).
- Package scripts and installers only call that, then give the files to the
  service user and enable and start the service. They write no config themselves.
- Each Linux package carries a setup helper, and so does each FreeBSD package, that
  the package-manager scripts call. The manager's own arguments (dpkg's
  `configure <old version>`, rpm's instance count, apk's and pacman's separate
  upgrade hook) are translated into three actions: install, upgrade and remove.
  The FreeBSD helper decides from state instead of from which `pkg` script called
  it. Both can be run again by hand to finish a setup.
- The Linux helper tells an interrupted install from a finished one by a marker, not
  by what exists. An install writes `/var/lib/thewatcher-setup/<component>.incomplete`
  first and removes it last, and an upgrade that finds the marker (or no service user)
  runs as an install. The package manager retries a failed install as an upgrade, and
  neither the user nor the config says whether the last one finished: an install can
  stop with both in place, and an agent installed without a server address legitimately
  has no config. Without the marker the helper would either leave an unenabled service
  or re-enable one an administrator disabled.
- The marker is kept in a directory only root can write, not in the config directory.
  That directory is handed to the service user, which could replace the marker with a
  symlink to a file root owns, and the next upgrade, running as root, would truncate
  it. Removing the package removes the marker.
- The helper runs `--init-config` as root in a root-owned directory and hands the
  directory to the service user afterwards.

## Alternatives considered

- **Package scripts write the config.** Needs no new binary option and looks
  simplest. Rejected: it must be written again for `sh`, for busybox `sh` and for
  Inno Setup's Pascal, none of it can use the server's own config code, and a
  missed key line silently turns encryption off.
- **Start the service once and let it generate the config** (what the guides said
  to do). Needs a running init system, a sleep and a stop, so it cannot work in a
  container or an image build and is racy everywhere.
- **Run `--init-config` as the service user** with `su` or `runuser`, which would
  avoid the directory ownership dance. Rejected because those differ between
  busybox and util-linux, depend on PAM, and have no Windows equivalent. The
  `chown` afterwards works the same everywhere.
- **Keep the manual guides.** The status quo.

## Consequences

- Every upgrade script relies on `--init-config` never altering an existing
  config. Changing that is a break for every platform and needs a new record.
- Config creation is unit-tested in C++ (`server_tests/config_test.cpp`,
  `agent_tests/config_test.cpp`), the binaries by `scripts/check_init_config.py`,
  and the helpers against a fake root with stand-in commands
  (`scripts/release/service_setup_test.py`, `freebsd_setup_test.py`).
- The server's database moves out of the config directory for packaged installs.
  A config made by hand with the default `DB_PATH` keeps it beside the config.
- The helpers and the generated maintainer scripts are part of the release
  pipeline, which can only be exercised on GitHub for the container, FreeBSD and
  Windows steps.
