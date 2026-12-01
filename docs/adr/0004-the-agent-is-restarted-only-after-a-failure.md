# ADR-0004: The agent is restarted only after a failure

Status: Accepted
Date: 2026-12-01

## Context

The server can send an agent a `DISCONNECT` command. The agent then ends its own
process on purpose and exits with status 0, which also ends a Windows service
(issue #85). It is how an operator takes an agent out of service remotely.

A service supervisor that restarts the process however it exits would start it
again, and the agent would reconnect (or enroll again) and undo the command.
systemd can tell the two cases apart with `Restart=on-failure`, which restarts
only after a non-zero exit. The other service managers the packages target have no
such setting: OpenRC's `supervise-daemon` and FreeBSD's `daemon -r` restart a
supervised process whenever it exits, by their documentation as I read it. I did
not run either of them in this session.

## Decision

- Under systemd, both the server and the agent use `Restart=on-failure`.
- The server is supervised on every platform. It exits non-zero on a failure and 0
  only after SIGTERM, so a supervisor that restarts it however it exits does no
  harm: `supervise-daemon` on Alpine, `daemon -R 5` on FreeBSD.
- The agent is **not** supervised on Alpine or FreeBSD. It is started in the
  background and stays down after a crash until someone starts it again.

## Alternatives considered

- **Supervise the agent everywhere with the same tool as the server.** Looks better
  in isolation: a crashed agent comes back by itself, which is what an operator
  expects of a monitoring agent. Rejected because a `DISCONNECT` would then be
  undone five seconds later.
- **`Restart=always` under systemd.** The same problem, and the same reason for
  rejecting it.
- **Change the agent so that `DISCONNECT` exits with a status of its own, and
  restart on every status but that one.** This would give every platform crash
  recovery without the problem. Not done: it changes the agent and what a service
  manager sees, and is a change to make deliberately, not as part of an installer.

## Consequences

- On Alpine and FreeBSD a crashed agent leaves its host unmonitored until it is
  started again. The installation guide says so.
- If the agent ever exits with a distinct status for `DISCONNECT`, supervise it
  everywhere and supersede this record. Until then, do not add a restart-always
  setting to an agent service definition: a test pins the OpenRC script to being
  unsupervised.
- The Windows service recovery actions are set by the installer
  (`sc.exe failure ... restart`, with the failure flag), and Windows applies them
  to a non-zero exit. That already matches this decision.
