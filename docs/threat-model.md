# Threat Model

This document records the security model for TheWatcher as of 0.6.x. It is a
working document for audit, design review, and regression testing.

## Assets

- Server CURVE secret key and approved agent public keys.
- Agent CURVE secret keys and pinned server public-key fingerprints.
- Dashboard session cookies and user password hashes.
- Monitoring data (which names the users logged in to each host and the
  addresses they came from), alert history, maintenance state, runbooks, views, and
  each tenant's users and group memberships.
- The separation between tenants: one tenant's users must not read or change
  another tenant's records.
- Server database contents and local configuration files.
- Outbound webhook destinations for alerts and scheduled reports.

## Actors

- Admins, operators and viewers of a tenant, whose level comes from the
  tenant's three built-in groups and who act only inside their tenant.
- Users of the global tenant, which also holds the built-in admin
  `thewatcher`; its admins set the server-wide retention in Control Panel.
- A user of one tenant trying to read or change another tenant's records.
- Approved agents with a server-approved CURVE public key.
- Pending agents on the plaintext enrollment endpoint.
- Unauthenticated network clients that can reach the API, enrollment socket, or
  data socket.
- A malicious browser page trying to drive an authenticated user's dashboard
  session.
- A compromised admin account, or a tenant admin (a customer, not someone who
  runs the server), attempting to use webhooks to reach internal services from
  the server host.

## Trust Boundaries

- Browser to REST API: cookie-authenticated HTTP. Production deployments should
  terminate TLS at a reverse proxy and bind the API to a trusted interface.
- Dashboard JavaScript to browser DOM: React escapes text by default; runbook
  markdown is stored as text and not rendered as HTML by the current dashboard.
- Agent enrollment to server: plaintext ZeroMQ REP used only to request
  approval and receive the server public key. First approval is trust-on-first-
  use; later approvals are checked against the pinned fingerprint. Agents fail
  closed: an approved reply must carry a key plus matching fingerprint, a
  reply contradicting a configured server key is rejected, and connecting
  without CURVE requires the explicit `--insecure` / `ALLOW_INSECURE=1`
  opt-in. Every new enrollment must carry its tenant's enrollment token, kept in
  the database; a request with none, an unknown one or a suspended tenant's is
  refused, and no setting turns the check off, so arbitrary hosts cannot create
  pending records. The reply is also
  untrusted text that is saved to the agent config: the server key must be
  exactly 40 Z85 characters decoding to a 32-byte key before it is used or
  stored, and a malformed or unreadable reply is dropped and retried on a new
  socket instead of stopping the agent.
- Agent data plane to server: ZeroMQ ROUTER with CURVE when the server has a
  public key configured. ZAP admits only approved agent public keys and
  reports the agent_id each key is bound to; every frame's claimed
  `agent_id` must match that authenticated identity.
- Server to database: local SQLite or PostgreSQL via configured DSN.
- Server to outbound webhooks: untrusted URLs stored by each tenant's admins
  (ADR-0024).

## Threats And Mitigations

### Spoofing

- Agent data spoofing is mitigated by CURVE plus ZAP approved-key checks, and
  the ZAP-authenticated identity is bound to the CURVE key: an approved agent
  cannot submit frames, ACK commands, or fetch config under another agent's
  id, and command ACKs are accepted only from the agent a command targeted.
- Enrollment spoofing is limited by manual approval, server-key pinning,
  the per-tenant enrollment token, strict field validation, and an
  immutable first-seen public key for pending records. First approval still
  relies on administrator judgment.
- Suspending a tenant cuts it off at once: its users' sessions are deleted in
  the same transaction as the flag and sign-in checks the flag in the
  statement that creates a session, the first-sign-in password change
  included; its approved agents' keys are held in ZAP under the change lock,
  which refuses new handshakes, and the data plane drops every frame of the
  tenant's agents, with CURVE or without; no command is sent to them (one
  asked for is refused, one queued before the suspension is dropped);
  approvals of its agents are refused, and a restarted server leaves its keys
  out until it is resumed. A resume
  makes the agents' open sessions current again, since a held key keeps its
  approval generation; deleting an agent still removes its key and ends its
  sessions for good.
- The authenticated identity is agent_id, CURVE key and key-approval
  generation (ZAP user id `<agent_id>:<generation>:<z85 key>`). libzmq fixes
  it once, at the handshake, so the server also compares the session key with
  the agent's current record, and the generation with ZAP's current one, on
  every frame. ZAP gives every fresh approval of a key a new generation, so
  deleting an agent and approving the same key again does not revive a
  session opened before the deletion. A live session opened with a key that
  was later deleted or replaced (for example the old key after a compromise,
  once the agent is deleted and approved again with a new key) is dropped
  without refreshing `last_seen` or the agent's command route. The session stays open at the
  transport level until the peer or the heartbeat timeout closes it; its
  frames just no longer count.
- **Key rotation flow.** An approved agent that enrolls again with a
  different key is refused with a "public key mismatch" reply (never
  "approved") and a WARNING is logged on the server. The
  record and its key are unchanged, so a spoofed enrollment
  cannot swap an approved agent's key. To rotate a key, an administrator
  deletes the agent, then the agent enrolls with its new key and is approved
  as a fresh pending record. Deleting removes the old key from ZAP, so no
  new session can use it, and the check above ends sessions that already
  exist.
- Dashboard user spoofing is mitigated by libsodium password hashes and random
  256-bit session tokens. Only the SHA-256 of a token is stored, so a copy of
  the database or a backup holds no usable logins. Logins are email addresses
  ([ADR-0020](adr/0020-users-sign-in-with-an-email-address.md)), unique on the
  whole server without regard to capitals, so `Ann@x.test` cannot be created
  beside `ann@x.test` to be mistaken for it.

### Tampering

- API mutations require an authenticated session of a high enough level, and
  every record they name must belong to the session's tenant (403 otherwise).
  The tenant check for users and group membership runs inside the store's
  write transaction, so a record cannot change hands between the check and
  the write.
- Each tenant's settings and report are its own operators' and admins'
  (webhook URLs its admins'), read and written only in the tenant the request
  acts in. Only the global tenant's admins, acting in it, change the
  server-wide retention and create, rename, suspend, resume and delete
  tenants; everyone else gets 403.
- The tenant a request acts in comes from the `X-TheWatcher-Tenant` header,
  checked on every request against the user read with the session: only a
  user of the global tenant may name a tenant other than their own, and acts
  there at their own level. Anyone else gets 403 before the tenant is looked
  up, so the header neither widens access nor reveals which tenant ids exist.
  The session never stores the choice, so a forged or stale header changes
  nothing a session could not already do.
- An agent's tenant is set when its record is created and never changed by a
  heartbeat or a re-enrollment, so an agent cannot move itself into another
  tenant.
- SQL writes use parameter binding in SQLite and PostgreSQL stores.
- Config files are KEY=VALUE only and are bounded by size during parsing.
- All agent-supplied timestamps are advisory: metric rows, alert times and
- Every string an agent supplies is untrusted text. It is made safe once, on
  ingest: invalid UTF-8 is replaced with U+FFFD before status evaluation,
  storage, webhooks and reports (so JSON serialisation cannot throw and
  PostgreSQL cannot reject the row), and every such string is passed through
  one log sanitiser (`thewatcher::text_safety::sanitize_log_text`, in
  `common-rs/thewatcher/src/text_safety.rs`) before it is logged. The sanitiser replaces
  control characters, Unicode line separators and invalid bytes with `?` and
  truncates, so an agent cannot forge log lines or inject terminal escapes.
  retention pruning run on the server's receive clock.
- Log-monitor paths, journal units, Event Log channels and patterns are
  validated server-side, restricted to admins, and enforced against
  agent-local allowlists the server cannot change (`LOG_ALLOWED_DIRS`,
  `LOG_ALLOWED_JOURNAL_UNITS`, `LOG_ALLOWED_EVENT_CHANNELS`).
- Store integrity: a user is created together with their first group, and a
  membership change that takes away a user's last group puts them in `viewer`
  in the same transaction, so no user is ever left without a group. A database
  read error is an
  exception, never "no rows": a locked database cannot make `is_silenced`
  return false or `get_session` log a user out silently. Heartbeats use
  narrow updates, so a stale snapshot cannot revert maintenance state or a
  collector config. Residual risk: a store call that fails mid-way surfaces
  as an HTTP 500 and the caller retries.

### Repudiation

- Alerts, silences, maintenance windows, runbooks, and user operations store the
  acting login where the current API contract supports it.
- Logs record security-relevant actions such as login failures, agent approval,
  command queueing, and webhook rejection.
- Authentication and authorization events (login success, failure and
  lockout, logout, every 403, user create/disable/enable/delete, group
  membership changes, password changes, session revocation and tenant
  changes) are written as `AUDIT` lines at NOTICE with
  the acting user, client address and target. An action taken in another
  tenant through the tenant header also names that tenant (`tenant=<id>`), so
  a global user's work in a tenant is attributed to them, not to the tenant's
  users. Client-supplied values are
  sanitised so they cannot forge log lines. See `docs/logging.md`.
- Log files are appended to and rotated by size (`LOG_MAX_SIZE_MB`,
  `LOG_MAX_FILES`), so a restart or crash does not erase earlier evidence and
  the default `INFO` level cannot fill the disk. Residual risk: an operator
  who sets `LOG_LEVEL=trace` with rotation off can still exhaust disk space.

### Information Disclosure

- Session cookies are HttpOnly, SameSite=Strict, Secure, and scoped to `/`.
- Every list the API returns is filtered by the session's tenant: users,
  agents, pending enrollments, metrics, agent history, alerts, silences,
  maintenance windows, runbooks and views. Alerts are filtered inside the
  database through their agent's tenant. A view may only name agents of its
  own tenant, and it is visible to its owner or, when public, to its tenant;
  never to another tenant. The full level-by-route policy and its test matrix
  are in [authorization.md](authorization.md).
- Metrics hold the user name, terminal, source address and login time of every
  login session on a host. Every user of the tenant, viewers included, can read
  them, and the logged-in users alert puts the names and addresses in the alert
  history and in the tenant's webhook messages. The status history holds the
  same text. Metrics are deleted after `metrics_retention_days`. Alerts are
  deleted after `alerts_retention_days`, but an open one is kept until it is
  acknowledged or deleted. Status history is deleted after
  `status_history_retention_days`, except the newest row of each indicator, so
  the last text of the Logins light stays while the host exists. The pending
  status keeps the names of who is logged in now, until they log out. Turning
  the monitor off for a host stops its light and alerts, but its agent still
  reports the sessions.
- A `*` silence or maintenance window, and a generic runbook, apply only to
  agents of the tenant that created them, so one tenant cannot silence or
  annotate another tenant's alerts. The status engine and `is_silenced`
  compare the tenant of the entry with the agent's.
- A record of another tenant is answered 403, an unknown id 404. A user can
  therefore learn that an id (an agent name, or a numeric id of an alert,
  user, group, silence, window, runbook or view) exists in some other tenant,
  but not read or change it. This is accepted: agent names are visible host
  names and the numeric ids are small sequential integers, so hiding them
  would hide little, and one rule is easier to test.
- One public key is bound to at most one approved agent across all tenants
  ([ADR-0022](adr/0022-tenants-share-the-servers-one-curve-key.md)), so a key
  approved in one tenant cannot be approved again in another.
- PostgreSQL DSNs are logged with password values redacted (`redact_dsn`: keyword/value strings including quoted passwords, and `postgresql://` URIs). `make_store` logs only the redacted DSN. Residual risk: a password inside an unrecognised DSN form would be logged; the DSN lives in the server config, which is owner-only.
- The generated server config is written atomically with owner-only
  permissions on non-Windows platforms, and the load path warns when an
  existing config is group/world readable. On Windows the installer grants
  only SYSTEM and Administrators on the config directory; the same is
  recommended for manually installed services.
- The agent config holds the CURVE secret key. It is written through an
  owner-only temporary file in the same directory that is flushed and renamed
  over the target (mode 0600 on POSIX; a protected DACL for SYSTEM,
  Administrators and the owner on Windows), every write error is reported, and
  a value containing CR or LF is refused so that no field, including the
  server key learned during enrollment, can inject extra config lines such as
  `SERVER_ADDRESS` or `ALLOW_INSECURE`.

### Denial Of Service

- Login failures are rate-limited per login (fixed window that resets on
  expiry), counted by the lower-cased login so that changing its capitals
  does not give a fresh allowance, and throttled per source IP across all
  logins. An IPv6 source
  counts as its /64 network, since one host can use any address in it.
- The client address used for throttling is taken from forwarding headers
  only when the TCP peer matches `TRUSTED_PROXIES` (addresses or CIDR ranges).
  Headers are parsed strictly; a malformed value goes to its own
  `unknown-client` bucket rather than the proxy's address, so a hostile client
  cannot throttle every user behind the proxy.
- The limit check and the failure count are one atomic step, so a burst of
  concurrent guesses cannot exceed the per-account limits while the password
  hash runs.
- A trusted range only matches peers of its own address family (`::/0` does not
  trust IPv4 peers, and IPv4-mapped IPv6 peers count as IPv4). A forwarding
  header that is present but empty, holds no address, or contains any empty or invalid entry (for example a trailing comma or junk left of the client) is treated as
  malformed (own bucket), never as "no header".
- A login attempt holds a slot in the throttle counters while its password is
  verified; the slot is returned on success or on an unexpected error, and
  only a genuine credential failure keeps it. A successful login therefore
  never erases the slots of other attempts still in flight. A slot is released
  only against the counter window it was taken in, so an attempt that outlives
  its window cannot decrement or erase a newer window's entry.
- A session is created only if the password hash the login verified is still
  the user's current hash and the user is still enabled (one atomic store
  statement), so a login that races a password reset or a disable cannot
  create a session after the old ones were revoked. The password update and
  the session revocation are one atomic store operation.
- Unknown and disabled logins are verified against a dummy Argon2 hash
  (random password hashed at startup with the real parameters), so
  the response time of those paths is close to a real failure, which reduces
  (but does not eliminate) timing-based login enumeration.
- Sessions are revoked when a user's password changes (all of the user's
  sessions, except the caller's own on a self-service change), when a user is
  disabled (one atomic store operation, so re-enabling cannot restore old
  sessions; enabling also drops any leftover sessions; on PostgreSQL the login
  locks the user row with FOR SHARE and the change runs UPDATE then DELETE as
  two statements in one transaction) or deleted (the sessions
  table cascades). Enabling a user drops leftover sessions only on a real
  disabled-to-enabled change, in the same transaction; a repeated enable of an
  enabled user succeeds and revokes nothing. Expired sessions are purged at
  most every five minutes (a failed purge is retried) from login and session
  validation, and from the server's periodic job, so an idle server purges
  too. The five minutes are counted on a monotonic clock from the end of the
  last successful purge, so a slow purge or a wall-clock jump cannot make
  purges run back to back or stop them. A request looks up its session with
  a fresh reading of the clock after its purge, so a session that expired
  while the purge waited for a lock is refused (401), not accepted. On
  PostgreSQL the purge skips rows another transaction holds
  (`FOR UPDATE SKIP LOCKED`); a skipped row is already expired, so no request
  accepts it, and a later purge removes it.
- A login containing a NUL byte is rejected (400) at login and user
  creation, before the throttle keys are built. The stores bind names as C
  strings, so otherwise `admin\0x` would reach `admin` under fresh throttle
  keys and sidestep the per-pair and per-login limits.
- A self-service password change is applied only while the stored hash is
  still the one the current password was verified against, the user is still
  enabled and the session that sent the request still exists and has not
  expired, all checked in the one UPDATE, in the same transaction that revokes
  sessions. An admin reset that lands in between wins: the change is refused
  with 409, nothing is revoked and no success is audited (`password_change`
  `conflict`). A disable (even one followed by an enable), a sign-out, an
  expiry or any other revocation of the caller's session that lands in between
  also wins: the change is refused with 401, nothing is changed and
  `password_change` `session_ended` is audited, so a session that was ended
  cannot still set a new password.
- The caller's session stays valid until the change commits. SQLite runs the
  change under `BEGIN IMMEDIATE`, the only write lock, so no sign-out can
  commit inside it. PostgreSQL locks the caller's session row `FOR SHARE`
  right after the UPDATE: a sign-out on another node that already deleted the
  row makes the change wait, and if that sign-out commits the change is
  refused (401) and rolled back; a sign-out that starts later waits for the
  change to commit. Both lock the users row before the sessions row, the
  order a disable and an admin reset use, and a sign-out locks only the
  sessions row, so none of them can deadlock. An expired-session purge skips
  locked rows, so it never waits behind a change either.
- Expiry is judged when the change runs, not when the request arrived: both
  stores read the clock once their transaction has begun (SQLite then holds
  the write lock) and again after their last statement, just before they
  commit. A session that expires while the change waits for a lock, or while
  it runs, ends the change with 401 and `password_change` `session_ended`.
- A wrong current password is audited once, as `password_change` `failure`.
  Handlers that audit their own 403 mark the response, and the post-routing
  hook then skips its generic `permission_denied` line; every other 403 is
  still audited there.
- Changing your own password (any level, including an admin) needs the
  current password: a missing or non-string `current_password` is 400 and a
  wrong one is 403 with nothing changed and no session revoked. An admin reset
  of another user needs none. A wrong guess takes a slot in the same throttle
  counters as a failed login, under the same keys (client address plus the
  caller's login, the login alone, and the address alone), and is
  audited as `password_change` `failure`. Once a limit is reached the route
  answers 429 whatever the password. A stolen session therefore cannot
  brute-force the password any faster than a login can, and cannot lock the
  owner out by changing it.
- The `sessions` table stores `SHA-256(token)` as lowercase hex; both stores
  hash inside every method that takes a token, and `get_session` returns the
  caller's raw token, so a value read back from the store is never hashed
  twice. Tokens carry 256 bits of randomness, so an unsalted hash is enough.
  A database made by a release before 0.13.0 is refused at start
  ([ADR-0023](adr/0023-the-multi-tenant-release-starts-from-an-empty-database.md)),
  so no raw tokens from an earlier release can be present.
- Every ZMQ socket caps inbound message size (`ZMQ_MAXMSGSIZE`: 64 KiB
  enrollment, 4 MiB data plane) and bounds the connection handshake
  (`ZMQ_HANDSHAKE_IVL`); enrollment replies use a send timeout so a stalled
  client cannot block the data-plane thread.
- The agent's outbound queue is bounded and its sends never block, so a
  stalled or unreachable server cannot exhaust agent memory or hang its
  shutdown. Config-driven intervals and the process limit are range-checked
  (1-3600 s, 1-60 s, 1-1000), so a malicious or buggy `CONFIG_UPDATE` or
  command cannot put the agent into a busy loop. Residual risk: metrics are
  dropped oldest-first while the server is unreachable.
- CBOR payloads are structurally pre-validated (nesting depth cap, declared
  container counts must fit the remaining bytes) before the decoder can
  allocate from them; a malformed multipart enrollment request is drained and
  answered instead of wedging or crashing the REP state machine.
- Enrollment is rate-limited per agent_id and per source address with
  pruned tracking maps, and the pending-approval queue is size-capped per
  tenant. Only a request that authenticated (by its approved key or a valid
  tenant token) counts toward the limits, so unauthenticated junk cannot lock
  out real agents sharing its address or naming their ids; the price is two
  indexed reads per refused request
  ([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)).
- Approval and revocation are enforced per frame: rejected or deleted agents
  stop contributing data on their live session without waiting for a
  reconnect.
- The ROUTER and the agent's DEALER use ZMTP heartbeats (10 s interval, 30 s
  timeout and TTL) and TCP keepalive, so a peer that vanished without closing
  its connection (power loss, VM reset, NAT change) is dropped within about
  30 s. The ROUTER also uses `ZMQ_ROUTER_HANDOVER`, so a reconnecting agent
  replaces a stale connection that still holds its routing id instead of
  being ignored. Handover is safe only because the routing id is merely an
  address (#141): identity comes from ZAP, commands go to the route learned
  from authenticated frames, and each frame is checked against the session
  key.
- The server refuses to start when the directory holding its config (CURVE
  secret key, database path) can be changed by other local users, and creates a
  missing one private (SYSTEM, Administrators and owner on Windows, `0700` on
  POSIX). Without this, a standard user could pre-create
  `C:\ProgramData\TheWatcher` and plant or swap `TheWatcherServer.conf`. The
  directory is checked, not repaired. Every existing ancestor up to the root is
  checked as well (owner trusted; no group/other write without the sticky bit on
  POSIX; no delete, delete-child, change-permissions, take-ownership or
  generic-all right for other accounts on Windows), so a user who can write to
  `/shared` cannot rename the checked directory away after the check. On
  Windows an ACL entry the check cannot interpret (object-specific allow) is
  treated as unsafe rather than skipped. A config path through a symlink or junction is walked
  component by component and each link is judged where it lives (its
  directory, the link's own owner or ACL), so another user cannot retarget a
  link on the path after the check, and missing levels are created only after the
  deepest existing level passed, so a planted link cannot be used to create
  directories in its target; a level is created without following links and only
  a directory just created is chmodded, so a link that appears in the race
  window cannot redirect the mode change. `--uninstall-service` runs before the
  check. Residual risk: the agent config under its
  own data directory is not checked yet.
- Config parser file and line sizes are bounded to avoid unbounded local input,
  and values are range-checked at load (ports, offline interval, database type,
  CURVE keypair), so a typo cannot silently disable offline detection or
  encryption. Unknown keys only warn, so a config from a newer release still
  loads after a downgrade; the residual risk is a typo in an optional key being
  noticed only in the log.
- REST API inputs are bounded by one set of limits (`server-rs/src/validation.rs`,
  listed in [api.md](api.md)): string lengths, list sizes, numeric ranges and
  timestamps, so oversized records cannot bloat the database or the dashboard
  poll. Ids are parsed strictly (400 for malformed, 404 for unknown, 403 for
  another tenant's) and errors never carry exception text. Alert lists are
  filtered, scoped to the caller's tenant and paged inside the database, so
  one request cannot load the whole alerts table.
- Deleting an agent also deletes its silences, maintenance windows, runbooks and
  view references in one transaction, so a re-enrolled agent with the same id
  cannot inherit a silence that suppresses its alerts.
- The API refuses request bodies over 1 MiB (413) and bodies that have not
  arrived within 30 seconds (408), and serves at most `4 * max(8, cores - 1)`
  connections at once; more wait until one closes. A client that holds that many
  connections open still delays everyone else until its 5 s timeouts end, so a
  fronting reverse proxy should limit connections per client.
- An hourly retention job prunes metrics, status history, handled alerts, log
  matches, expired silences and ended maintenance windows, independent of
  agent traffic, so a flapping indicator or noisy log watch cannot grow the
  database without bound. Retention periods are configurable. Expired sessions
  are purged by the server's periodic job as well as from requests, so an idle
  server does not keep them.

### Elevation Of Privilege

- A session's level is the highest of its user's groups, read from the
  database with the session on every request, so taking a user out of a group
  takes effect on their next request without ending their sessions. Each
  tenant has only the three built-in groups; users cannot create groups or
  give a group more rights.
- Browser-origin checks reject credentialed cross-origin unsafe methods when an
  `Origin` or absolute `Referer` header is present. The comparison uses the
  browser origin tuple of scheme, host, and default-normalized port; local
  loopback dashboard ports are the only allowed different-port exception.
- Generic runbook links require an admin because they are attached to the
  alerts of every agent of the tenant; agent-scoped links need an operator of
  the agent's tenant.
- Runbook URLs are validated on write (absolute http/https, no whitespace or
  control characters, 2048 bytes) and re-checked when attached to an alert or
  rendered, so a `javascript:` URL in an old database is neither sent to webhook
  receivers nor shown as a link. Residual risk: a link may point to any http(s)
  site an authorised operator chooses.
- Log monitors make an agent read local files, journal units or Event Log
  channels and surface their contents on the dashboard, so configuring them
  requires an admin of the agent's tenant; the agent additionally only reads regular files
  inside its local `LOG_ALLOWED_DIRS`, units in `LOG_ALLOWED_JOURNAL_UNITS` and
  channels in `LOG_ALLOWED_EVENT_CHANNELS`. A unit or channel name is checked
  against a fixed character set on both sides, so it cannot name a file
  (an `.evtx` path) or widen the journal match. The Windows agent runs as
  LocalSystem and can read the Security channel, which holds account names
  and addresses: it is read only when the operator allowlists it.
- A log-monitor pattern that backtracks exponentially (`(a+)+$`, `(a|aa)*c`,
  `.*.*.*z`) would block the agent collection thread while it holds the
  collector lock (#169). `common/log_pattern.hpp` refuses back-references,
  repeated groups that contain a quantifier or alternation, back-to-back
  overlapping unbounded quantifiers (also through a group, an optional or
  zero-width atom, or a POSIX class) and more than three unbounded
  quantifiers; the server rejects such a pattern with 400 when the config is
  saved and the agent refuses it again. Residual risk: the check is
  structural and conservative, so an unusual pattern that it accepts could
  still be slow on a 4 KiB line in the C++ agent. The Rust agent, which the
  Linux packages and the Windows installer ship, matches with the linear-time
  Rust `regex` crate, which removes that risk there.
- The built-in first-run admin account cannot be disabled or deleted on either
  storage backend, and no-op disable/delete requests return an error instead
  of `{"ok":true}`.
- User management is scoped to the tenant. An admin creates, disables,
  enables and deletes users of their own tenant and changes their group
  membership; a user or group of another tenant is refused with 403. The
  scope check is done by the store inside the write transaction, which reads
  the target's tenant and groups again there (`BEGIN IMMEDIATE` on SQLite;
  row locks on PostgreSQL), so the answer reflects the state the write sees.
- Each tenant keeps at least one enabled admin: taking the last one out of
  the admin group, disabling or deleting them is refused with 409. The check
  runs in the same transaction as the write, under SQLite's single write lock
  or, on PostgreSQL, after locking the tenant's admin group row, so two
  concurrent requests removing two different admins, on one server or on two
  sharing the database, cannot both pass it. The built-in admin `thewatcher` never
  leaves the global tenant's admin group, so the global tenant, and with it
  Control Panel, always has an admin.

## Webhook SSRF Controls

Alert and report webhook URLs are parsed by a shared validator. It accepts only
plain `http://` URLs (the server's webhook client has no TLS and does not
follow redirects) and rejects malformed
authorities, userinfo, invalid ports, localhost, loopback, private, link-local,
multicast, documentation (`3fff::/20` too), benchmark, IETF protocol assignments
(`192.0.0.0/24`), Teredo (`2001::/32`), and other non-public literal IP ranges.
IPv6 literals are parsed before range checks so alternate textual forms of the
same restricted address are handled consistently.

Webhook delivery runs on a separate worker thread with a bounded queue (256)
per tenant (4096 in all, the longest queue giving way first), taken in turn,
so one tenant cannot crowd out another's, and 2 s
or 5 s timeouts and limited retries. One deadline covers resolving the host
name, connecting to any of its addresses, sending and reading the answer, so a
slow resolver or a receiver that answers one byte at a time cannot hold the
worker, and at most 4 lookups the worker stopped waiting for run at once, so a
resolver that never answers cannot pile up threads. The path is percent-encoded (control characters, CR and LF included)
and the fragment dropped before it goes on the request line, so a stored URL
cannot add headers to the request. The URL is validated when it is saved (`400`
otherwise) and again before a notification is queued, so the worker only
posts to validated targets. Every tenant's webhooks are held to these checks,
and none may be given an exception for internal receivers but the global
tenant's
([ADR-0024](adr/0024-every-tenants-webhooks-stay-off-internal-addresses.md)). A slow or hostile
endpoint can no longer stall the data plane; at worst notifications are
dropped when the queue is full.

A host name is checked again after it is resolved: every address in the
answer that falls in those restricted ranges is dropped, and the client
connects only to the rest, so a name whose DNS record points at loopback, a
private network or the cloud metadata address `169.254.169.254` is not sent to
([ADR-0015](adr/0015-webhooks-never-reach-restricted-addresses-by-name.md)).
The check runs on the very addresses the client connects to, not a separate
lookup, so a record that changes between a check and the connection cannot
slip past it. Restricting outbound egress at the host or network layer is
still worth doing when webhooks are enabled.

## Residual Risks

- The API server is plain HTTP. Use a reverse proxy for TLS, HSTS, request body
  limits, and external exposure; [Reverse Proxy](reverse-proxy.md) has complete
  nginx, Apache httpd, Caddy and IIS configurations.
- Initial enrollment is trust-on-first-use. Operators must verify pending agent
  identity before approval; a host that holds a tenant's enrollment token can
  create pending records in that tenant (bounded by rate limits and the
  1,000-record queue cap per tenant). Anyone who can read the database can read
  every tenant's token and do the same, but cannot approve them. A leaked token
  is replaced by regenerating it; agents already approved keep working.
- An attacker who can reach the login endpoint can repeatedly lock a single
  login out for 15 minutes at a time; per-source-IP throttling slows this
  but cannot prevent it from a distributed position.
- Behind a trusted proxy, `X-Real-IP` is believed as sent. A proxy that does
  not overwrite it lets clients choose their throttling bucket, so configure
  the proxy to set it (or strip it and rely on `X-Forwarded-For`).
- A self-service password change keeps the caller's current session. A stolen
  session cannot change the password without the current one, but it can
  still use the account until it expires. Signing out ends only the current
  session; other sessions of the account end when the password is changed
  (self-service keeps only the session that changed it), when an admin resets
  the password, or when an admin disables the account. There is no "sign out
  everywhere" action. Audit lines share the server log file and are not tamper
  proof.
- A tenant's users can learn that an agent name or a numeric id exists in
  another tenant (403 rather than 404), though not read or change it; see
  Information Disclosure.
- A new agent joins the tenant whose enrollment token it sends
  ([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)), and
  that tenant's operators and admins, or the global tenant's, approve it. The
  token is one per tenant and is not tied to a host: a host that has it can ask
  to enroll, and manual approval is what stops it. A record never moves to
  another tenant; a pending or rejected agent that asks with another tenant's
  token is refused. A regenerated token stops enrolling at once: the pending
  record is written only if the token is still the tenant's in the same
  transaction, so a request that looked the old token up just before creates
  nothing.
- The agent IP address shown on the dashboard is the peer address the server
  saw (ZeroMQ `Peer-Address`). Behind a NAT or proxy it is that device's
  address, and an agent can be reached from several addresses over time (the
  last one wins). It is only parsed as an IPv4 or IPv6 literal before it is
  stored, logged or put in JSON (#65); it is a display aid, never used for
  authentication or access control.
- The built-in first-run `thewatcher` account gets a generated password, never a
  published one
  ([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)).
  It opens no session: the first sign-in with it must set a new password. Until
  then it sits in `initial-admin-password.txt` beside the config, owner-only like
  the CURVE secret key in the config itself, so whoever can read the config can
  read it. The Linux packages print it to the terminal that ran the install, so
  a captured install transcript (a CI log, `script`, a provisioning tool's
  output) holds it until that first sign-in changes it, and on Debian and
  Ubuntu apt keeps the package scripts' output in `/var/log/apt/term.log`, which
  the `adm` group can read; the Windows setup log never does. A database from an older release whose admin still has the
  published `look_at_me` is still exposed: that password opens no session
  either ([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)), but
  until it is changed anyone who reaches the API first can choose a new one.
- A webhook reaches any public address. A receiver at a public address that
  relays requests into an internal network is outside the server's checks;
  egress filtering at the network layer covers that.
- Agent compromise can still produce false local metrics for that host. The
  server authenticates the agent identity, not the truth of host telemetry.
- Log monitoring of files, the journal and the Event Log is disabled until the
  operator sets `LOG_ALLOWED_DIRS`, `LOG_ALLOWED_JOURNAL_UNITS` or
  `LOG_ALLOWED_EVENT_CHANNELS` on the agent; hardlinks to files outside the
  allowlist cannot be detected. A journal monitor also reads what systemd and
  other root daemons log about its unit (as `journalctl -u` does), which may
  name other units.
- Windows installs made before 0.8.0 keep the old config-directory ACL (Users:
  modify) until the 0.8.0 installer is re-run.
- With `ZMQ_ROUTER_HANDOVER`, an approved agent that sets another agent's
  agent_id as its routing id (only agents older than 0.9.0 use it) can take
  over that agent's connection, so the victim's frames stop arriving until it
  reconnects. It cannot read the victim's commands or send as the victim:
  commands go to the route learned from authenticated frames, and identity
  comes from ZAP. Without handover the same peer could instead block the
  victim by connecting first.
- A deleted or rotated agent's old session is not closed by the server
  (libzmq offers no way to close one peer from a ROUTER); its frames are
  dropped until the peer disconnects or the heartbeat timeout ends it. This
  also holds when the same key is approved again after the deletion.
- Without CURVE (explicitly insecure mode) nothing vouches for the `agent_id`
  in a frame, so the server drops frames whose `agent_id` does not match the
  enrollment format before any lookup; the id can never reach storage or JSON
  with invalid UTF-8 or control characters.
