# ADR-0021: Each tenant enrolls agents with its own token

Status: Accepted
Date: 2026-12-10
Amended: 2026-12-11 (the owner's choices for approved agents, other tenants'
records, headless installs, the dashboard and the order of the rate limits,
made while it was built)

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

Building it raised five more questions, which the owner settled on 2026-12-11:

- an agent enrolls again every time it starts, so an approved agent must not be
  cut off when its tenant's token is regenerated;
- an agent whose record is in one tenant may come back with another tenant's
  token;
- headless installs and the release smoke tests need the global tenant's first
  token without a browser;
- where in the dashboard the token is shown;
- whether the rate limits should now come before the token is looked up,
  since that lookup reads the database where the old check compared a string.

## Decision

Each tenant has one enrollment token, stored in the database. The token in an
enrollment request decides which tenant the agent joins. Nothing else in the
request affects that.

- **The token.** 24 random bytes as 48 hexadecimal characters, made with each
  tenant (the global tenant's when the database is set up) and stored readable
  beside its hash.
- **In the dashboard.** The Agents page has an Enrollment token panel above
  Pending Enrollments, for the tenant's admins and for global admins working in
  the tenant: the token is masked until Show, Copy puts it on the clipboard,
  and Regenerate asks for a confirmation first. The API is
  `GET /api/enrollment-token` and `POST /api/enrollment-token` (regenerate),
  for the same people; both answers are `Cache-Control: no-store`, and the
  regenerate is audited as `enrollment_token_regenerate` without the token.
- **Regenerating** replaces the old token immediately, and new agents that use
  the old one are refused.
- **An approved agent is answered by its key.** An agent that presents the key
  it was approved with is answered "approved" whatever token it sends, or none
  (owner, 2026-12-11): it only learns the server's public key, which it already
  has, and nothing in its record changes. So regenerating a token never cuts
  off an agent that is already running. While its tenant is suspended it is
  told to wait instead, with a message that does not say "rejected", which the
  agent would treat as final; it keeps asking and is approved again once the
  tenant is resumed.
- **A record never changes tenant.** A pending or rejected agent of one tenant
  that asks with another tenant's token is refused with a message saying it is
  enrolled in another tenant and must be deleted there first (owner,
  2026-12-11). Its record stays where it is, and the server log names both
  tenants. Otherwise one tenant's admins could take over another tenant's
  agent.
- **The global tenant's first token** is made when the database is set up.
  `ENROLLMENT_TOKEN` is removed from the server config, and `--init-config` no
  longer writes it. A config that still sets it starts, with a warning that
  says where the token is now; the value is ignored. Headless installs and the
  release smoke tests read the token with `TheWatcherServer
  --print-enrollment-token`, run as the service account (owner, 2026-12-11):
  it reads the database the config names, prints only the token, and creates
  nothing, so it fails on a database no server has set up yet. The agent
  installers do not change: they already pass the token to the agent, which
  sends it as before.
- **Finding the tenant.** The server looks a token up by its hash, using
  libsodium's generic hash
  ([ADR-0012](0012-the-rust-server-uses-libsodium-for-passwords-hashes-and-tokens.md)),
  instead of comparing it with each stored token. That way, how long a lookup
  takes reveals nothing about the tokens the server holds.
- **No token, no enrollment.** A new agent is refused, with the same answer
  each time ("invalid enrollment token"), when it has no token, an unknown
  token, or the token of a suspended tenant. Only the server log says which.
  The pending record is written in one transaction with a second check that
  the token is still its tenant's and the tenant not suspended
  (`Store::upsert_pending_agent`), so a token regenerated, or a tenant
  suspended, while a request is under way creates nothing, also when several
  servers share a PostgreSQL database.
- **Pending enrollments belong to a tenant.** A pending enrollment belongs to
  the tenant its token named. Operators and admins of that tenant, or of the
  global tenant, approve or reject it. Each tenant can hold up to 1,000 pending
  enrollments, which was the limit for the whole server. One tenant therefore
  cannot fill a shared queue and block the others. The total stays bounded,
  because only global admins create tenants.
- **Only a request that authenticates is rate-limited** (owner, 2026-12-11).
  The server reads the agent's record and, unless the agent is answered by its
  key, looks the token up, before the per-agent_id (10 s) and per-address
  (1 s) limits, as the token check came before them when the token was in the
  config. A request with no valid token or key is refused without counting, so
  junk sent from an address shared by many hosts (a NAT) cannot hold back the
  real agents behind it, and junk naming an agent's id cannot hold back that
  agent.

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
- **Check the token on every request, approved agents included.** Simpler.
  Rejected (owner, 2026-12-11): agents enroll on every start, so regenerating a
  token would cut off every running agent of the tenant at its next restart,
  and replacing a leaked token would mean reinstalling the fleet.
- **Rate-limit by address before the lookups.** A flood of bad tokens would
  then cost no reads of the database. Rejected (owner, 2026-12-11): the junk
  would also hold back every real agent sharing its address, and the lookups
  it saves are two point reads, on the agent's primary key and the token
  hash's unique index.
- **Move a record to the tenant whose token it sends.** Rejected: any holder of
  a tenant's token could then take an agent away from the tenant it is in.
- **Print the first token from the installer, or keep it in a file.** Rejected:
  package managers log what installers print, and a file beside the config is
  one more copy of a secret to keep in step with the database. A command run
  on demand as the service account reads the one copy there is.
- **Put requests without a token in the global tenant's queue.** This would
  have kept older agents enrolling. Rejected: every install starts from an
  empty database
  ([ADR-0023](0023-the-multi-tenant-release-starts-from-an-empty-database.md)),
  so no installed agent depends on enrolling without a token.

## Consequences

- This record was written before the code that follows it, and amended on
  2026-12-11 as it was built (0.13.0).
- [ADR-0003](0003-a-fresh-install-is-closed-by-default.md)'s rule that enrollment
  needs a token still stands, and becomes stricter: no setting turns it off.
  Only where the token is kept changes, so ADR-0003 is not superseded. Once
  this record is built, ADR-0003's statement that a new server config holds the
  token no longer describes the server.
- Anyone who can read the database can read every tenant's token. With it they
  can create pending enrollments, but not approve them.
- Every refused enrollment request costs the server two indexed reads, where a
  bad token used to cost a string comparison.
- The installer does not show the global tenant's first token. A global admin
  copies it from the dashboard, so the dashboard must be reachable before the
  first agent is installed (ADR-0003 keeps it on loopback by default), or reads
  it on the server host with `--print-enrollment-token`.
- A leaked token is replaced by regenerating it; agents already approved keep
  working, so only installs still to come need the new one.
