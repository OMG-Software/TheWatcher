# ADR-0003: A fresh install is closed by default

Status: Accepted
Date: 2026-12-01

## Context

The server's built-in defaults are made for a developer on one machine: the HTTP
API listens on every interface (`API_HOST=0.0.0.0`), it is plain HTTP, the
dashboard has a default account (`thewatcher` / `look_at_me`), and agents may
enroll without a token (enrollment is trust-on-first-use, so any host that can
reach port 5556 creates a pending enrollment). An installer that starts the
service with those defaults puts all of that on the network the moment it
finishes.

The project owner chose, on 2026-12-01, to have the packages apply safer defaults
and to open the agent ports in the firewall, so that a fresh install both works
and is not exposed.

## Decision

- **The API listens on loopback.** A new server config has `API_HOST=127.0.0.1`.
  The dashboard is published through a TLS reverse proxy, or `API_HOST` is changed
  on purpose.
- **Enrollment needs a token.** A new server config has a random 192-bit
  `ENROLLMENT_TOKEN`, written as 48 hexadecimal characters and never printed. The
  agent installers take the same value. Since 0.13.0 each tenant's token is in
  the database instead, and no setting turns the check off
  ([ADR-0021](0021-each-tenant-enrolls-agents-with-its-own-token.md)); the rule
  that enrollment needs a token stands.
- **Only the agent ports are opened, and only on first install.** TCP 5555 and
  5556, never 8080. On Windows the rule is for the server executable on the Domain
  and Private profiles only. On Linux it is added when `ufw` or `firewalld` is
  running. FreeBSD and other firewalls are left alone. An upgrade never adds a rule
  back, so an administrator who removed or narrowed it keeps that.

## Alternatives considered

- **Keep the server defaults.** The dashboard answers at once on every interface
  with no extra step, which is attractive for a demo. Rejected: it exposes a
  default login over plain HTTP and lets any reachable host create pending
  enrollments on every host that installs the package.
- **No token.** Fewer things to carry from the server to each agent. Rejected for
  the same reason: the token is what keeps arbitrary hosts from creating
  pending-agent records. The cost is that an administrator must copy it.
- **Change no firewall.** The safest for the host. Rejected: on a host with an
  active firewall the install would report success and the agents could not
  connect, which is the failure the project is trying to remove.
- **Open the Windows rule on every profile, or without tying it to the program.**
  Simpler. Rejected: it would open the monitoring ports on a Public network, and
  for any program that happens to listen on them.
- **Restrict the Linux rule to a network** (the guides used `10.0.0.0/8` as an
  example). A package cannot know the administrator's network, so a fixed range
  would silently fail for everyone else.

## Consequences

- The Linux rule allows every source. That is the minimum for agents to connect and
  wider than most networks need; the documentation tells the administrator to
  narrow it. Narrowing it is a decision that belongs to the administrator and is
  never undone by an upgrade.
- A fresh server cannot be reached from another machine's browser until a reverse
  proxy or an `API_HOST` change is in place.
- Moving back to the old defaults, or dropping the token, changes the exposure of
  every new install. That needs a new record that supersedes this one.
