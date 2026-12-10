# ADR-0021: Each tenant enrolls agents with its own token

Status: Accepted
Date: 2026-12-10

## Context

An agent enrolls by sending a request to the server's enrollment port.
[ADR-0003](0003-a-fresh-install-is-closed-by-default.md) made a fresh install
require a token: `--init-config` writes a random `ENROLLMENT_TOKEN` into the
server config, the agent installers are given the same value, and a request
without it is refused. A request with the right token creates a pending
enrollment, which an operator approves by hand. The server holds at most 1,000
pending enrollments in total.

With tenants
([ADR-0018](0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)),
the project owner chose on 2026-12-10 that each tenant generates its own token
in the dashboard and copies it from there. The token decides which tenant the
agent joins. The owner also made these choices:

- each tenant has one active token, and generating a new one replaces it;
- approval stays manual;
- a request without a token is always refused.

## Decision

Each tenant has one enrollment token, stored in the database. The token in an
enrollment request decides which tenant the agent joins. Nothing else in the
request affects that.

- **Generating.** A tenant's admins generate its token in the dashboard, and
  can view and copy it again later. Generating a new token replaces the old one
  immediately, and requests that use the old one are refused. Agents that have
  already enrolled are not affected, because the token is only used to enroll.
- **The global tenant's first token** is generated when the database is
  created. `ENROLLMENT_TOKEN` is removed from the server config, and
  `--init-config` no longer writes it. The agent installers do not change: they
  already pass the token to the agent, which sends it as before.
- **Finding the tenant.** The server looks a token up by its hash, using
  libsodium's generic hash
  ([ADR-0012](0012-the-rust-server-uses-libsodium-for-passwords-hashes-and-tokens.md)),
  instead of comparing it with each stored token. That way, how long a lookup
  takes reveals nothing about the tokens the server holds.
- **No token, no enrollment.** A request is refused, with the same answer each
  time, when it has no token, an unknown token, or the token of a suspended
  tenant.
- **Pending enrollments belong to a tenant.** A pending enrollment belongs to
  the tenant its token named. Operators and admins of that tenant, or of the
  global tenant, approve or reject it. Each tenant can hold up to 1,000 pending
  enrollments, which was the limit for the whole server. One tenant therefore
  cannot fill a shared queue and block the others. The total stays bounded,
  because only global admins create tenants.

## Alternatives considered

- **Keep one token in the server config.** Installers and the config would not
  change. Rejected: one token cannot say which tenant an agent belongs to.
  Also, both servers in an active/standby pair would have to keep the token in
  step in two files, while the database is already shared.
- **Approve automatically when the token is right.** This saves a step in large
  rollouts. Rejected: the token ends up in install scripts and package logs.
  Manual approval is the defence `docs/threat-model.md` relies on against a host
  that has obtained the token.
- **Show the token once and keep only its hash.** Nothing readable would be
  left in the database. Rejected: the token only puts a request in the pending
  queue, and admins copy it into install scripts again and again. A token that
  could not be shown again would get regenerated, which breaks every script
  that uses it. Revisit if a token is ever allowed to approve on its own.
- **Several tokens per tenant, or one token per agent.** A leaked token would
  then be worth less, and could be revoked on its own. Rejected for now: the
  owner asked for one token, and a fleet install script uses the same token for
  every host.
- **The agent names its tenant in the request.** This is simple. Rejected: an
  agent could then ask to join any tenant. The token, which only that tenant's
  admins can see, is what shows the agent was meant for that tenant.
- **Put requests without a token in the global tenant's queue.** This would
  have kept older agents enrolling. Rejected: every install starts from an
  empty database
  ([ADR-0023](0023-the-multi-tenant-release-starts-from-an-empty-database.md)),
  so no installed agent depends on enrolling without a token.

## Consequences

- This record was written before the code that follows it.
- [ADR-0003](0003-a-fresh-install-is-closed-by-default.md)'s rule that enrollment
  needs a token still stands, and becomes stricter: no setting turns it off.
  Only where the token is kept changes, so ADR-0003 is not superseded. Once
  this record is built, ADR-0003's statement that a new server config holds the
  token no longer describes the server.
- Anyone who can read the database can read every tenant's token. With it they
  can create pending enrollments, but not approve them.
- The installer does not show the global tenant's first token. A global admin
  copies it from the dashboard, so the dashboard must be reachable before the
  first agent is installed. ADR-0003 keeps the dashboard on loopback by
  default.
