# ADR-0007: A FreeBSD package stops its service only when it is removed

Status: Accepted
Date: 2026-12-01

## Context

- `pkg` ends every process a package script leaves running, however the script
  detached it. The first smoke test of the packages found a service that was dead
  before the install had finished. So `post-install` cannot start the service, and
  the package scripts pass `THEWATCHER_NO_START=1` so that the helper only enables it.
- pkg-script(5) for FreeBSD 14.2 gives the order of an **upgrade**: the new
  `pre-install`, the old `pre-deinstall`, replace the files, the new `post-install`.
  The old package's `post-deinstall` is not in the list.
- The package used to stop its service from `pre-deinstall`. An upgrade ran that
  stop, and nothing could start the service again: every upgraded service stayed
  down until an administrator noticed. `HANDLE_RC_SCRIPTS`, with which pkg restarts
  services itself, defaults to `NO`. An automated review found this.
- Removal does need a stop. A service left running after `pkg delete` has no rc
  script to stop it and a binary that no longer exists.
- Not checked: the ordering in pkg versions other than the one of FreeBSD 14.2, which
  is the only release the packages are built for. The smoke test installs the
  packages over themselves (`pkg add -f`) and fails if a running service is not still
  running, which checks the ordering on 14.2 in the FreeBSD VM.

## Decision

- The package has no `pre-deinstall` script. Its `post-deinstall` script stops the
  service, which only a removal runs.
- By then the rc script and the helper are gone, so the script sends SIGTERM to the
  supervisor named in `/var/run/thewatcher_<component>.pid` (the one `daemon -P`
  writes; it forwards the signal to the service, as `service ... stop` does) and
  waits for it to exit. It signals the process only when it is called `daemon`, because
  a pid file left by a crash can name an unrelated process that has the number now.
- An upgrade therefore leaves a running service running, on the binary it was started
  from. The `post-install` message says how to restart it onto the new one.

## Alternatives considered

- **Keep stopping in `pre-deinstall` and start again in `post-install`.** Impossible:
  `pkg` ends what `post-install` starts.
- **Mark the upgrade in the new `pre-install` and let the old `pre-deinstall` skip
  the stop.** `pre-install` also runs on a first install, so the marker has to be
  cleared by `post-install`; one left by a failed install would make a later removal
  skip the stop, so it needs an expiry too. It is state kept to learn what the
  documented ordering already says.
- **Start the service after pkg has finished, from a detached job.** The job is a
  descendant of the script and is ended with it, and `at` and `cron` are not part of
  a default install.
- **Stop in `pre-deinstall` unless the environment says it is an upgrade.**
  pkg-script(5) lists no such variable.

## Consequences

- An upgrade does not put a new binary to work until the service is restarted, by the
  administrator or by pkg with `HANDLE_RC_SCRIPTS=YES`. `docs/installation.md` says so.
- The decision depends on pkg not running the old `post-deinstall` during an upgrade. If
  a pkg version did, an upgrade would stop the service as it did before this record: no
  worse than that.
- The rc.d scripts start `daemon` with `-f`. Without it a started service keeps its
  caller's output open, and `service ... start` over ssh does not return; the first
  complete run of the FreeBSD release job waited on it until the job timed out.
- Covered by `scripts/release/release_tool_test.py` (the generated scripts, and
  `post-deinstall` run against a real process), `freebsd_setup_test.py` (the rc.d
  scripts) and `freebsd-smoke.sh`.
