# ADR-0025: The Linux packages install an agent config to fill in

Status: Accepted
Date: 2026-12-28

## Context

An agent needs two values for its first start that only the administrator knows:
the server's address and its tenant's enrollment token. Installed without them, the
agent package left no config at all
([ADR-0005](0005-an-agent-without-a-server-address-is-installed-but-not-started.md)),
only a message that scrolled past. Whoever set up a new host had to find out the
file's name, place, owner and mode, and which of its options a first start needs.

ADR-0005's rule still holds: an agent that is not configured must not start, because
its built-in default is `127.0.0.1`. Until now "there is no config file" was the test.

## Decision

- The Linux agent package ships `/usr/share/thewatcher-agent/TheWatcherAgent.conf`:
  `THEWATCHER_SERVER=YOUR_SERVER` and `ENROLLMENT_TOKEN=YOUR_TOKEN`, with comments.
  Nothing else, because the agent makes or defaults the rest.
- When an install or upgrade finds no config and is given no address, the setup helper
  copies that file to `/etc/thewatcher-agent/TheWatcherAgent.conf`, for the service
  user only. A config that exists is never replaced by it.
- While either placeholder is in the config, the service does not start. The helper's
  `agent configured` says whether one is left, and both service definitions ask it:
  systemd's `ExecCondition` (the unit is skipped, not failed) and OpenRC's `start_pre`.
- Running the setup with `THEWATCHER_SERVER` set still works and replaces a config
  that has a placeholder left. If that had been edited it is kept as
  `TheWatcherAgent.conf.unfinished.` and six random characters.

## Alternatives considered

- **Ship the file in `/etc` as an rpm `%config(noreplace)`.** The usual way, and
  needs no copying. Rejected: the agent rewrites its config when it enrolls, so rpm
  would see an edited file on every host, rename it to `.rpmsave` when the package is
  removed, and lose the identity that ADR-0002 keeps. It would also be in place before
  the install script runs, where a config means "already set up".
- **Comment the two lines out.** Then a file nobody edited is a valid config, and the
  agent would start against `127.0.0.1`.
- **Let the agent itself refuse the placeholders.** Works for a run by hand too, but
  the unit would fail and be restarted every five seconds until the file is edited.

## Consequences

- Setting up a host is: install, edit two lines, start the service.
- The placeholders are part of the contract between the template, the helper and the
  messages. Changing one means changing all, and still accepting the old one.
- The FreeBSD package and the Windows installer are unchanged. Windows asks for both
  values; FreeBSD still leaves no config.
