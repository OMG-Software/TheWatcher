# Architecture

TheWatcher has four primary runtime pieces: server, agent, common protocol, and
dashboard. The server is written in Rust ([Rust server](rust-server.md)); the
agent has a Rust and a C++ implementation ([Rust agent](rust-agent.md)).

This document describes how the system works. Why it is not built another way,
where that would otherwise be easy to undo by accident, is in the
[architecture decision records](adr/index.md).

## Server

Files (the crate `thewatcher-server`, in `server-rs/src/`):

```text
main.rs, app.rs, cli.rs          entry point, run modes, command line
config.rs                        TheWatcherServer.conf
server/                          ZeroMQ loop: data plane and enrollment
api/                             REST API
store/ (sqlite.rs, postgres.rs)  Store trait and both backends
status_engine.rs
alert_pipeline.rs
offline_alerts.rs
notification_worker.rs
report_generator.rs
zap.rs
```

The server runs on Linux and Windows only. FreeBSD has the C++ agent, not the
server
([ADR-0010](adr/0010-the-server-is-written-in-rust-for-linux-and-windows.md)).

Responsibilities:

- Load or create `TheWatcherServer.conf` (KEY=VALUE format).
- Bind the ZeroMQ ROUTER data socket on `bind_address`.
- Bind the ZeroMQ REP enrollment socket on `enrollment_address`.
- Start the HTTP REST API on `api_host:api_port`.
- Log the endpoints and port actually bound (`ROUTER bound to ...`,
  `Enrollment REP bound to ...`, `REST API on host:port`). They differ from the
  configured values only when a ZeroMQ address ends in `:*` or the API port is
  `0`, which asks the OS for a free port; the `Server` exposes them through
  `router_endpoint()`, `enrollment_endpoint()` and `api_port()` once startup has
  succeeded. These wildcard values are for tests; the config loader does not
  treat them specially.
- Persist agents and metrics through the `Store` trait: `SqliteStore` (default) or `PostgresStore` (`DB_TYPE=postgres`).
- Persist tenants, their groups and users, sessions, status history, alerts,
  silences, views, runbooks, maintenance windows, log matches, and server
  settings.
- Keep every tenant's records apart: a session reads and changes only its
  own tenant's records ([Tenants](#tenants)).
- Persist per-agent CPU, memory, disk, and network status thresholds.
- Approve/reject/delete enrolled agents.
- Dispatch queued commands to agents over the existing agent connection.
- Respond to agent config refresh requests.
- Mark approved connected agents offline after their effective offline
  timeout (see Server Maintenance Tick).
- Evaluate submitted metrics, record status transitions, and create alerts only
  on worsening transitions.
- Raise every alert through one path, `AlertPipeline` (see
  [Alerts and notifications](#alerts-and-notifications)).
- Deliver alert webhooks and scheduled report digests on a separate worker
  thread, never on the data-plane thread.

The server does not initiate network connections to agents.

### Server threading

- **The loop thread** owns the ZeroMQ context (2 IO threads), the CURVE ROUTER
  socket, the enrollment REP socket and the ZAP handler's inproc socket. It
  polls the sockets and, once a second, runs the maintenance tick (below). The
  `StatusEngine`, the learned command routes and the dispatch bookkeeping
  belong to it and are used by no other thread.
- **The API runtime** is a tokio multi-thread runtime with 2 worker threads
  (named `api`). It accepts connections, parses HTTP/1 (hyper) and enforces
  the connection limits. Every handler is synchronous and runs on the
  runtime's bounded blocking pool (`4 * max(8, cores - 1)` threads, the most
  cpp-httplib's pool grew to), so a slow database call never stalls the IO workers.
  Handlers see the loop's state only through thread-safe copies (for example
  the set of agents that have a learned route).
- **The notification worker** is one thread with a bounded queue per tenant
  ([Delivery worker](#delivery-worker)).
- **The main thread** waits for a stop signal (or the Windows service
  manager's stop) or for the server thread to die, then stops everything and
  joins.
- **The store** has one database connection behind one mutex
  ([Store threading and transactions](#store-threading-and-transactions)).

Every lock is held through a guard (`MutexGuard`), as the RAII-lock rule in
[Development](development.md#coding-standards) requires.

### Status Engine Lifecycle

The server owns one long-lived `StatusEngine`. Its per-agent state (stale-value
clocks and the anomaly baseline cache, keyed by agent and indicator) therefore
survives from one metrics frame to the next. The engine is only used from the
server's run loop thread. It shares the server's `AlertPipeline`.
`evaluate_metrics` does not prune anything.

Status rules:

- Grey means "no data" (for example a NaN or infinite reading). A transition to
  Grey never raises an alert.
- Blue means maintenance. A transition to Blue never raises an alert.
- Grey and Blue carry no severity when they are the previous state: leaving
  either for Yellow, Amber or Red is a worsening and alerts (after the
  configured consecutive readings), leaving them for Green does not. No
  history at all counts as Grey, so a first status that is already a problem
  alerts too.
- Every consecutive reading worse than the current status counts towards the
  confirmation, whatever its level; once enough have arrived, the least
  severe level among them is confirmed. Readings at 96%, 91%, 96% (Red,
  Amber, Red) with three required confirm Amber.
- A worsening transition is stored with the alert it raises in one transaction
  (`AlertPipeline::raise_for_transition`); the pipeline's checks only read. If
  the alert cannot be stored, neither is the transition, so the next reading
  still sees the old status and raises the alert. The pending confirmation
  count is cleared only once the transition is stored, so that reading does
  not have to count the consecutive readings again.

### Maintenance State Machine

Manual, timed and scheduled maintenance share one state machine in
`StatusEngine`:

- `enter_maintenance(agent, reason, until_ms, now)` sets the flag and clears
  the agent's active alerts in one store transaction
  (`Store::enter_agent_maintenance`), then marks the agent's real indicators
  Blue: `cpu`, `memory` and every indicator already in its status history
  (`disk:<mount>`, `network:<iface>`, `process:<name>`, ...). If the
  transaction fails nothing changed and the step is retried; if only the Blue
  marking fails, the next tick marks them (an agent counts as marked only once
  the marking has worked).
- `exit_maintenance(agent)` clears the flag. Indicators stay Blue until the
  next metrics frame replaces them; the first real reading after maintenance
  alerts normally even if it is already Red. Entering and leaving maintenance
  also resets the agent's stale-value clocks and baselines, so readings frozen
  during maintenance are not flagged stale afterwards.
- Timed manual maintenance (`until_ms > 0`) ends when `now >= until_ms`.
  `until_ms = 0` is open ended and ends only on resume. If a maintenance
  window is active when it expires, the agent moves straight into the window's
  maintenance in the same tick.
- A PAUSE command acknowledged by the agent keeps the reason and expiry the API
  already stored; only an agent not yet in maintenance gets the open-ended
  reason `command`.
- A scheduled maintenance window covering an agent (`agent_id` or `*`) starts
  maintenance with the reason `mw:<window reason>` and ends it when the window
  is over. Only maintenance whose reason starts with `mw:` is ended by a
  window; manual maintenance is never ended by the absence of a window.
- Maintenance set by the API (`POST /api/agents/:id/maintenance`, pause) sets
  the flag and clears active alerts through the same store transaction; the
  next tick marks the indicators Blue.
- When maintenance ends on the server's side (`POST /api/agents/:id/resume`,
  timed maintenance that expires with no window to take over, or a window that
  ends), the agent is owed a RESUME (`Api::owe_resume`): an agent keeps its
  paused state across a lost connection, and nothing else would unpause it.
  It is queued at once if the agent is reachable, and the data plane sends it
  again on a frame from the agent when the agent comes back from offline, or
  when no RESUME of its is waiting for an ACK (an unacknowledged command is
  dropped after 5 minutes), until the agent acknowledges one. An agent put
  back in maintenance is owed nothing. The debt is held in memory, so a
  server restart forgets it. Resume works for an offline agent too; only an
  agent of a suspended tenant is refused (`409`).
- "In maintenance" means the agent's stored maintenance flag, for manual,
  timed and scheduled maintenance alike. The state machine is the only writer
  of the flag for timed and scheduled maintenance, and both `StatusEngine`
  (it skips metric evaluation) and `AlertPipeline` (it suppresses every alert
  kind) read that same flag, so they agree at a window boundary: the tick that
  ends a window clears the flag, and alerts are raised again from then on.

### Server Maintenance Tick

`Server::run_periodic_maintenance` runs about once a second from the run loop,
independent of any agent traffic. It:

1. reconciles maintenance (above);
2. runs the retention job at most once an hour (`run_retention`).

The once-a-second offline scan sits next to it. The rule lives in
`OfflineAlerts` (`offline_alerts.rs`), which marks silent agents
offline and then raises their `Heartbeat` alerts through `AlertPipeline`:

- Base timeout: the `offline_after_seconds` setting of the agent's tenant
  (dashboard Settings, 10-86400; ADR-0018), falling back to the
  `OFFLINE_AFTER_SECONDS` config value (default 60) when the tenant never
  saved one. A non-positive config value disables offline detection for every
  tenant that has not saved its own. The scan reads every tenant's setting
  once per tick, not once per agent.
- Effective timeout per agent: `max(base, 3 x heartbeat_interval)`. With the
  default 5 s heartbeat the base applies; a 60 s heartbeat gets 180 s, so an
  agent heartbeating on time never flaps offline.
- A tenant's saved setting overrides the config value in both directions: a
  saved value of 0 or less disables offline detection in that tenant, and a
  saved positive value enables it even when `OFFLINE_AFTER_SECONDS` is 0 in the
  config.
- Agents of a suspended tenant are left out of both steps (ADR-0018): the
  data plane drops their frames on purpose, so their silence is no loss. The
  resume restarts the timeout of those still counted as connected (it sets
  their `last_seen` to the resume), so they have a full timeout to deliver
  again before the scan counts them offline and alerts.
- The same per-agent timeout expires an agent's learned command route when it
  has sent no frame for that long. With offline detection off, routes still
  expire, after three heartbeat intervals (the floor of the rule above), so
  the API refuses commands for a silent agent either way. For a route, a
  heartbeat of 0 or less counts as 1 s, so no route times out in under three
  seconds.
- Expiry runs every second, under the API's change lock, which the loop
  takes without waiting: a second in which an API change holds it is
  skipped. It first sends the commands already queued, so a command admitted
  under the lock goes out before its route can expire. Each run reads the
  setting and the approved agents' heartbeat intervals once (not once per
  route), so a heartbeat interval changed while an agent is silent counts at
  once. When the offline scan or those reads fail, routes still expire, with
  the setting last read (at first, the configured default) and the interval
  each route last had.
- Agents in maintenance are never marked offline.
- An agent an operator disconnected on purpose (#156) is marked offline but
  raises no alert until it sends a frame again.
- A newly offline agent gets one open `Heartbeat` alert, archived when it
  reconnects.

### Data Retention

`run_retention` prunes, per run (hourly, and once at server start). The
periods cover the whole server, not one tenant: global admins set them in
Control Panel (`/api/control/settings`).

| Data | Setting (days) | Default | Rule |
| --- | --- | --- | --- |
| Metrics | `metrics_retention_days` | 30 | older rows are deleted |
| Status history | `status_history_retention_days` | 90 | older rows are deleted, except the newest row of every agent/indicator (it is the current state) |
| Alerts | `alerts_retention_days` | 90 | older alerts are deleted only once acknowledged or soft-deleted; open alerts are never pruned |
| Log matches | `log_matches_retention_days` | 30 | older rows are deleted |
| Silences, maintenance windows | `alerts_retention_days` | 90 | deleted once expired / ended for longer than the period |

Invalid or non-positive values fall back to the default. Sessions are not
pruned by this job. The tick also drops the engine's cached state (stale-value
clocks, baselines) of agents that were deleted.

## Agent

There are two implementations of the agent, with the same protocol, config,
command line and service ([Rust agent](rust-agent.md)). The Linux packages and
the Windows installer ship the Rust one. FreeBSD (which has no server) and
source builds on other Unix systems use the C++ one. This section describes
both.

Files:

```text
agent/main.cpp                  agent-rs/src/{main,app,cli}.rs
agent/config.cpp                common-rs/thewatcher/src/config.rs
agent/enrollment.cpp            agent-rs/src/enrollment.rs
agent/agent.cpp                 agent-rs/src/runtime.rs
agent/collectors/*              common-rs/thewatcher/src/collectors/*
```

Responsibilities:

- Load or create `TheWatcherAgent.conf`.
- Generate a stable agent id and CURVE keypair on first run.
- Submit enrollment requests until approved or rejected.
- Learn the approved server public key, persist its pinned fingerprint, and
  reject later approvals from a different server key.
- Establish a ZeroMQ DEALER connection to the server data endpoint.
- Collect metrics periodically and submit `METRICS` frames.
- Send `HEARTBEAT` frames on their own timer, independent of the collection
  interval, pause state and the metrics backlog.
- Send `CONFIG_REQUEST` on connect and every 10 seconds, also while paused, so
  dashboard changes reach the agent promptly.
- Apply `CONFIG_UPDATE` responses.
- Execute server commands such as pause, resume, restart collectors, status, and
  disconnect.

The agent is always the side that establishes connections.

### Agent threading and shutdown

- The IO thread owns the DEALER socket. It never blocks: sends are
  non-blocking, the socket only queues on completed connections
  (`ZMQ_IMMEDIATE`), and the outbox lock is never held across a ZeroMQ call.
- The outbox is bounded: 64 urgent frames (heartbeats, acks and config
  requests) and 32 bulk frames (metrics and log matches, which share the one
  limit). Urgent frames are sent before bulk ones, each class in order. When
  the urgent class is full its oldest frame is dropped; when the bulk class is
  full its oldest metrics snapshot is dropped, or, with none queued, the oldest
  log match, except that a new snapshot is dropped itself rather than a match.
  A dropped log match is never sent again, while the next interval brings new
  metrics. A class with a limit of 0 holds
  nothing and drops each frame as it arrives; both agents count every dropped
  frame. ZeroMQ PING/PONG keepalive detects half-open connections.
- The connection state follows the real handshake (socket monitor), not the
  `connect()` call. The agent greets the server and requests its config as soon
  as the handshake completes.
- The collection thread is the only owner of the collectors. The IO thread
  posts config changes, process-limit changes, restart and status requests to
  it, and it applies them between collection passes. Restart and status
  commands are acknowledged once the work is done.
- One stop request, made at any time (signal, service stop, `DISCONNECT`),
  stops enrollment and every thread; enrollment waits are interruptible, so
  Ctrl-C returns within about a second even while awaiting approval.
- A `DISCONNECT` command acknowledges, then makes the agent stop and the
  process exit (the Windows service reports STOPPED).

## Common Protocol

Files:

```text
common/protocol.hpp
common/commands.hpp
common/metrics.hpp
common/crypto.hpp
common/logging.hpp
common/windows_service.hpp
common/signal_guard.hpp
common/stop_relay.hpp
common/zmq_retry.hpp
common/log_settings.hpp
```

`common/` is the C++ agent's. The Rust agent and the Rust server share the
library `common-rs/thewatcher` (protocol, metrics, commands, crypto, logging) and
`common-rs/host` (signals, Windows service, ZeroMQ settings); the
[Rust agent](rust-agent.md#where-each-c-piece-went) page maps one to the other.

Protocol frames are CBOR-encoded `thewatcher::proto::Frame` values (libcbor
0.13.0 in the C++ agent, the Rust `thewatcher::proto` encoder in the Rust
agent and the server; the bytes are identical). Each frame is a definite-length CBOR array of `[type, agent_id,
timestamp_ms, payload, protocol_version]`. The payload is itself a CBOR-encoded
buffer whose shape is determined by `FrameType`.

### Protocol versioning and compatibility

`proto::PROTOCOL_VERSION` (currently 2) travels in every frame. It covers the
messages inside the payload too (enrollment, commands, metrics), because they
are always carried in a frame. Version 1 is the legacy four-element frame that
has no version field; a frame without one decodes as version 1.

Rules for every decoder in `common/`:

- Accept an array with **at least** the elements this build knows, never an
  exact count. Read the known elements and ignore any trailing ones.
- Optional elements added later (for example `NetworkMetrics.is_loopback`)
  are read only when present and default sensibly when absent.
- **Add new fields only by appending them** to the end of an array. Never
  reorder, remove or change the type of an existing element. A change that
  follows these rules is compatible in both directions and needs no version
  bump: old peers ignore the new field, new peers default a missing one.
- Bump `PROTOCOL_VERSION` only for an incompatible change. A decoder rejects a
  frame whose version is newer than its own (`Unsupported protocol version`)
  or is 0, so an incompatible peer fails with an explicit error instead of
  misreading data.

Compatibility with releases before 0.9.0: a 0.9.0 server reads frames and
payloads from older agents (a frame without a version, a 12-element
`NetworkMetrics`). Releases before 0.9.0 required exact array lengths, so they
cannot read the five-element frames 0.9.0 agents send. This is a one-time
break: **upgrade the server before the agents**. From 0.9.0 on, peers follow
the rules above.

Frame types:

| Frame | Direction | Purpose |
| --- | --- | --- |
| `HEARTBEAT` | Agent to server | Updates `last_seen`. |
| `METRICS` | Agent to server | Sends a structured `SystemMetrics` snapshot. |
| `COMMAND` | Server to agent | Queued operator command. |
| `COMMAND_ACK` | Agent to server | Command result. |
| `CONFIG_UPDATE` | Server to agent | Runtime settings response. |
| `ENROLL_REQUEST` | Agent to server | Enrollment request on the enrollment socket. |
| `ENROLL_RESPONSE` | Server to agent | Pending, approved, or rejected enrollment state. Approved responses include the server public key and BLAKE2b-256 fingerprint. |
| `CONFIG_REQUEST` | Agent to server | Requests current runtime settings after metrics submission. |

Commands are defined in `common/commands.hpp` (C++) and `thewatcher::commands`
(Rust) and CBOR-serialised. Metrics are defined in `common/metrics.hpp` and
`thewatcher::metrics`, CBOR-serialised on the wire, persisted as a CBOR BLOB in
the store, and converted to JSON in the server's API (`json.rs`'s `ToJson`
mappings, nlohmann-compatible, and `api/render.rs`) when served to the dashboard. The server
decodes agent frames with the lossy decoder (`thewatcher::proto::lossy`), which
replaces invalid UTF-8 with U+FFFD ([Data-plane liveness](#data-plane-liveness-and-session-binding)).

## Storage

Files:

```text
server-rs/src/store/mod.rs               Store trait, records, make_store
server-rs/src/store/sqlite.rs            SqliteStore (rusqlite, SQLite built in)
server-rs/src/store/sqlite/              schema, row mapping
server-rs/src/store/postgres.rs          PostgresStore (libpq)
server-rs/src/store/postgres/            schema, RAII wrappers over libpq
```

`Store` is the server storage boundary. `SqliteStore` and `PostgresStore`
(the latter only compiled when the `postgres` cargo feature is enabled at build
time; see [Rust server](rust-server.md#postgresql)) both persist:

- agent identity and enrollment state;
- approved/rejected flags;
- connected and maintenance state;
- maintenance reason and optional expiry;
- collection interval and process limit;
- tenants, each with its three groups (`viewer`, `operator`, `admin`);
- users (email logins), their group membership, password hashes, and sessions;
- the tenant of every agent, silence, maintenance window, runbook and view;
- status history and soft-deletable alerts;
- each tenant's settings (webhook URLs, scheduled reports, timeouts) and the
  server-wide retention settings;
- first seen and last seen timestamps;
- metric snapshots;
- silences, saved views, runbooks, maintenance windows, and matched log lines.

Both backends create their tables on first start, in one transaction with
the schema version they record (`schema_version` in `server_settings`), and do
not migrate. A database made by a release before 0.13.0 (it has `agents` or
`users` but no `tenants`) is refused before anything is written, with an error
that asks for an empty database. So is a database with tenants whose recorded
version is not this build's `SCHEMA_VERSION`: one an earlier 0.13.0 build made
records none, and one a newer release made records a higher number
([ADR-0023](adr/0023-the-multi-tenant-release-starts-from-an-empty-database.md)).
PostgreSQL uses `current_schema()`, so the store lives in whichever schema the
connection's `search_path` selects (set it with `options=-csearch_path=myschema`
in `POSTGRES_DSN`; the default is `public`). The bootstrap of a new database
creates the global tenant (id 1), its three groups and the built-in admin
`thewatcher` in its `admin` group, in one transaction. The PostgreSQL
constructor runs the schema setup and that bootstrap in one transaction that
holds `pg_advisory_xact_lock`, so server nodes starting together queue behind
one another instead of racing, and a failed start leaves nothing half made.
The lock is transaction-scoped on purpose: it also works behind pgBouncer in
transaction pooling mode.

### Tenants

Every user belongs to one tenant, and so does every agent, silence,
maintenance window, runbook and view; an alert belongs to its agent's tenant
([ADR-0018](adr/0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)).
A session carries its user's tenant, level and whether that tenant is the
global one; the store reads all three with the session on every request, the
level being the highest of the user's groups
([ADR-0019](adr/0019-permissions-come-from-three-built-in-groups-in-each-tenant.md)).
`Api::current_session` then applies the `X-TheWatcher-Tenant` header: for a
user of the global tenant who names another tenant it moves
`session.tenant_id` there, keeping the user's own in `user_tenant_id`; anyone
else naming a tenant not their own is refused with 403. Every check below
reads `session.tenant_id`, so a global user acting in a tenant gets exactly
what that tenant's users of the same level get. What belongs to the whole
server (settings, reports, changes to tenants, Control Panel's lists) goes
through `Api::require_global_level`, which also asks that the request acts in
the global tenant. Reading the tenants is the exception: `GET /api/tenants`
uses `require_level(Viewer)` and answers by `session.global`, so a global user
lists every tenant whichever tenant it names and anyone else their own. What
is the user's own (their session and their own password) goes through
`Api::require_signed_in`, which does not read the header. `Api::audit_as` adds `tenant=<id>` to the audit line of an
action taken in another tenant.

- The API passes `session.tenant_id` to every store list (users, groups,
  silences, maintenance windows, runbooks, views, alerts through
  `AlertQuery.tenant_id`) and checks the tenant of every record a request names
  (`api/auth.rs`: `require_agent_access`, `user_in_tenant`, and per-route
  checks): another tenant's record is 403, an unknown id 404.
- Membership and account changes take the acting tenant and refuse another
  tenant's user or group inside their write transaction (`OUT_OF_SCOPE`); the
  same transaction enforces that a user keeps a group (`ONLY_GROUP`), that a
  tenant keeps an enabled admin (`LAST_ADMIN`) and that the built-in admin
  stays one (`BUILT_IN_ADMIN`).
- The status engine and the store's `is_silenced` and runbook lookup match a
  `*` window, `*` silence or generic runbook only to agents of the same
  tenant.
- A suspended tenant's agents are cut off. Under the change lock (which
  approval also holds, and which refuses an agent of a suspended tenant),
  `POST /api/tenants/:id/suspend` reads the tenant's approved agents, sets the
  flag, then holds their keys in ZAP (`ZapHandler::hold_key_bound_to`); the
  read comes first so that nothing can fail once the flag is stored. A held
  key refuses new handshakes and has no current generation, but keeps its
  binding and generation: the resume binds the same agent again (`add_key`),
  which makes the sessions the agents kept open current again, so they deliver
  without reconnecting. Deleting an agent still removes its key, so a later
  approval gets a new generation (#183). The data plane also reads each
  frame's tenant (`Store::tenant_suspended`, one read by primary key that
  counts nothing, unlike `get_tenant`) and drops a suspended tenant's frames
  and forgets the route, so a suspension holds without CURVE too. Commands
  follow the same rule: command admission (`Api::admit_command`) answers 409
  for an agent of a suspended tenant even while the server still holds its
  connection, maintenance sends it no PAUSE, and `dispatch_commands` drops a
  command queued before the suspension and forgets the route; the suspension
  itself takes the tenant's commands still in the queue out of it, so a resume
  that follows at once cannot send them. Each queued command also records how
  many suspensions the server had made when it was queued, and each tenant
  the count at its latest one (`Api::suspended_since`), so a command the loop
  had already taken from the queue is dropped even if its tenant is resumed
  before the loop gets to it. A `CONFIG_REQUEST` is answered
  without waiting, as a command is sent, so an agent that does not read its
  replies cannot keep the loop, and so the suspension gate, held. The loop holds
  the suspension gate (`Api::suspension_gate`, shared) from reading a frame's
  or command's tenant to the last thing it does with it, and the suspend and
  resume routes take it exclusively while they store the flag and move the
  keys, so a frame or command read as active is done with before the
  suspension is stored, and nothing of the tenant is stored or sent after it.
  The offline scan holds the gate too, from reading the agents to raising
  their alerts, so it never pairs an agent read before a resume restarted its
  timeout with the flag from after it, and never alerts on an agent whose
  tenant was suspended after it was read. A resume restarts the timeouts only
  of a tenant that was suspended, after the refusals (the global tenant, one
  that does not exist), so a refused resume changes nothing.
  The loop never waits for the change lock while it holds the gate, so the
  two cannot deadlock.
  `server::bind_approved_agent_keys` skips the keys at startup, so after a
  restart they are not held but absent until the resume binds them.
- An agent's tenant is written when its record is created and never by
  `upsert_agent` afterwards. The enrollment token in the request decides the
  tenant: each tenant has one token in the database, looked up by its hash, and
  a request with no token, an unknown one or a suspended tenant's is refused.
  A pending or rejected agent that asks with another tenant's token is refused
  too, so a record never changes tenant
  ([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)).
  The pending record is written by `Store::upsert_pending_agent`, which checks
  the token and the suspension again in the same transaction (an immediate
  SQLite transaction; `FOR SHARE` on the tenant row in PostgreSQL, which the
  token replacement's and the suspension's `UPDATE` conflict with), so a
  regenerate or a suspension that lands during the request creates nothing.
- Logins are unique on the whole server by their lower-cased form
  (`access::login_key`, a unique `users.login_key` column), computed in Rust so
  that both backends agree
  ([ADR-0020](adr/0020-users-sign-in-with-an-email-address.md)).

### SQLite and PostgreSQL behave the same

Both backends sit behind the `Store` interface and the same scenario list
(`server-rs/tests/store_*.rs`, run through `store_scenarios!`) runs against
each. Where they used to differ,
the contract is now:

| Behaviour | Both backends |
| --- | --- |
| `get_metrics_in_window` | Newest `limit` rows (default 2,880) in `[since, until]`, oldest first. |
| Limit of 0 or less (`get_metrics`, `get_metrics_in_window`, `list_status_history`, `list_log_matches`) | Returns no rows. |
| Status history, metrics, alerts, agents, silences, log matches, views, runbooks, maintenance windows | Ordered by the documented column, then by id (or agent id), so ties are deterministic. |
| `list_groups` | By level: `viewer`, `operator`, `admin`. |
| `list_users` | Byte order of the lower-cased login (PostgreSQL uses `COLLATE "C"`, not the database collation). |
| `latest_metrics` | One row per agent; the later insert wins a timestamp tie; sorted by agent id. |
| `create_session` with an existing token | Replaces that session. |
| `prune_metrics_before` | Deletes in batches of 5,000 rows, using `metrics(timestamp_ms)`. |

Differences that remain, by design: SQLite stores booleans as integers and
uses `AUTOINCREMENT` ids; PostgreSQL uses `BOOLEAN`/`BIGSERIAL`. SQLite is a
single file written by one process; PostgreSQL is shared by several server
nodes, which is why multi-statement writes and the heartbeat alert insert are
atomic on the database (not only under the in-process mutex).

### PostgreSQL connection recovery

`postgres::raii::Connection` (`store/postgres/raii.rs`) runs every statement
through `exec`/`exec_params`. A connection found dead before a statement is
reset (`PQreset`, three attempts, 100/200 ms apart) and the statement runs. If
the connection dies during a `SELECT`, the `SELECT` is retried once on the new
connection. A write that dies with the connection is not repeated, because it
may already have been applied: it returns an error, and the next call reconnects. A
connection lost inside a transaction is never reset mid-transaction; the call
fails, the guard rolls back, and the next call reconnects. After a pgBouncer
restart or failover the server therefore recovers by itself, with at most one
failed write per outage. `PostgresStore::set_statement_hook` is a test seam (unset in production) that lets the tests cut the connection while a statement or transaction is in flight.
Add `connect_timeout=5` to `POSTGRES_DSN` so a
black-holed server does not stall a call for the OS default.

### Store threading and transactions

Files: `store/mod.rs` (`Synchronized`), `store/postgres/raii.rs`.

- One database connection per store, and a connection is used by one thread
  at a time. The store interface is declared once, in one macro in
  `store/mod.rs`, which generates the `Backend` trait the databases implement
  (`&mut self`), the `Store` trait the rest of the server calls (`&self`) and
  the forwarders in `Synchronized`. `make_store()` wraps the backend in
  `Synchronized`, which holds a single mutex for the whole of every public
  call. A transaction lives inside one call, so no other call can run inside
  it. Because the forwarders are generated from the one declaration, a new
  store method cannot be added without its lock. Tests can install a lock
  observer (`Synchronized::with_lock_observer`) that is told, with the method's
  name, when a call has to wait for the lock and when it takes it; race tests
  use it to prove that two calls really overlapped instead of inferring it
  from sleeps. Production installs none and takes the lock directly. The mutex
  is only ever held by a guard, so it is released however the call ends. A
  poisoned mutex (a thread panicked while holding it) is still taken, so one
  panic does not stop every later call. Backends never call back into the
  wrapper. Tests that construct `SqliteStore` or `PostgresStore` directly are
  single-threaded.
- A method that writes more than one row or statement is atomic. Use the
  RAII guard (`postgres::raii::Transaction` for PostgreSQL; SQLite uses
  rusqlite's transaction): it begins on construction, rolls back on drop unless
  `commit()` succeeded, and never fails from the drop, so the original error
  is kept. Do not start a transaction inside another one: share a private
  helper that does not begin its own (see `create_user_row`).
  PostgreSQL runs at READ COMMITTED whatever the DSN, role or database
  default says: `postgres::raii::Connection` sets it as the session default
  right after connecting (this covers single-statement writes such as the
  login's `FOR SHARE` insert), and `Transaction` begins with
  `BEGIN ISOLATION LEVEL READ COMMITTED`. The store's compare-and-swap updates
  and row locks rely on READ COMMITTED re-checking a row after waiting for its
  lock; under REPEATABLE READ or SERIALIZABLE (for example `options=-c
  default_transaction_isolation=serializable` in the DSN) those waits would
  end in serialization errors.
  Locks are taken in one order: the `tenants` row, then the tenant's admin
  `groups` row, then a `users` row, then a `sessions` row. A suspension locks
  the tenant row `FOR UPDATE`, sets the flag and then deletes the tenant's
  sessions; a sign-in locks its user and tenant rows `FOR SHARE` in the
  statement that inserts the session, so it either commits first (and its
  session is deleted) or waits and then finds the tenant suspended. A tenant
  delete locks the tenant row `FOR UPDATE` (which an agent insert's
  `FOR KEY SHARE` through the foreign key conflicts with, so an agent joining
  meanwhile is either counted or fails), then the tenant's groups and users
  `FOR UPDATE`, before the cascade. It needs the suspension committed, so no
  sign-in still holds the tenant's rows by then. Every change that can take an enabled
  member out of a tenant's admin group (disabling or deleting a user, taking a
  user out of `admin`) first locks that group's row `FOR NO KEY UPDATE` and
  only then runs the last-admin check, in a new statement that sees what the
  previous holder committed, so two removals of two different admins cannot
  both pass it. That lock does not conflict with the `FOR KEY SHARE` an insert
  into `user_groups` takes, so adding members and creating users never wait
  for it. Taking a user out of a group also locks the user's row, so two
  removals of a user's last two groups cannot both leave them groupless.
  A membership change takes the group rows before the user row, the order a
  tenant delete locks them in: adding a member locks its group `FOR KEY
  SHARE` first; taking one out locks the admin group (when it is the admin
  group), then the viewer group `FOR KEY SHARE`, which the viewer membership
  that replaces a user's last group needs for its foreign key, then the
  user.
  Transactions that lock both a `users` row and a `sessions` row take the
  `users` row first: a disable, an admin reset and a self-service password
  change (whose UPDATE locks the user and which then locks the caller's
  session `FOR SHARE`, so a sign-out on another node cannot delete it before
  the change commits). A sign-out locks only its `sessions` row, and the
  expired-session purge takes only rows no one else holds
  (`FOR UPDATE SKIP LOCKED`), leaving the rest to a later purge. Keep that
  order in new code so these cannot deadlock.
- A store method that judges time inside a transaction takes a `WallClock`
  (`&dyn Fn() -> i64`, milliseconds since the epoch) rather than a
  fixed time, and reads it after any wait for a lock and again after its last
  statement, just before the commit, so time spent waiting or running
  counts.
- Insert-if-absent across server nodes (`insert_heartbeat_alert_if_absent`,
  called by `AlertPipeline` for requests with `single_open_heartbeat`, which
  skips the webhook when it returns 0)
  cannot rely on the in-process mutex. On PostgreSQL the check and the insert
  run in one transaction holding
  `pg_advisory_xact_lock(hashtext('thewatcher:heartbeat:<agent_id>'))`,
  which serialises them per agent across every node. The lock only protects
  nodes that take it: a node older than 0.9.0 still scans then inserts
  without it, so upgrade every node before running a mixed cluster
  concurrently, or accept a possible duplicate Heartbeat alert during the
  upgrade. No unique index is used, so existing databases that already hold
  duplicates need no migration.
- Read paths return an error on a database error; "no rows" is never the
  result of a busy or failing statement. SQLite waits up to 5 seconds for a
  lock (`busy_timeout`).
- Never rewrite a whole agent row from a snapshot. Use the narrow setters
  (`touch_agent`, `set_agent_collection_interval`,
  `set_agent_heartbeat_interval`, `set_agent_process_limit`,
  `set_agent_collector_config`, `set_agent_runbook`, `set_agent_maintenance`,
  `set_agent_thresholds`, `set_agent_description`) or, for the configure
  modal, `save_agent_configuration`, which applies every field and the group
  memberships in one transaction. `upsert_agent` is for enrollment only.
- Database handles are owned by RAII types (rusqlite's `Connection`;
  `postgres::raii::{Connection, PgResult, Transaction}`, which free the libpq
  connection and results on drop).

## REST API

Implemented in `server-rs/src/api/` (hyper 1 on tokio; see [Server threading](#server-threading)). The complete route list with levels, request
and response shapes, error codes and input limits is in [api.md](api.md); the
table below is a summary of the main endpoints.

| Endpoint | Purpose |
| --- | --- |
| `POST /api/login` | Create an authenticated session (the store keeps only the SHA-256 of its token). The password generated for the built-in admin, and an older release's published default, open none until `new_password` replaces them ([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)). |
| `POST /api/logout` | Delete the current session. |
| `GET /api/session` | Return the current session. |
| `GET /api/agents` | List approved agents and runtime state, including `ip_address`. |
| `GET /api/pending-enrollments` | List pending enrollment records, including `ip_address`. |
| `POST /api/agents/:id/approve` | Approve enrollment and add the agent key to ZAP. |
| `POST /api/agents/:id/reject` | Reject enrollment and remove the key from ZAP. |
| `DELETE /api/agents/:id` | Delete the agent and its metrics. |
| `GET /api/groups` | List the tenant's three groups. |
| `POST /api/groups/:id/members`, `DELETE /api/groups/:id/members/:user_id` | Put a user in a group, or take them out of one. |
| `GET /api/users` | List the tenant's users. |
| `POST /api/users` | Create a user (`{login, password, group}`) in the caller's tenant. |
| `PUT /api/users/:id/disable`, `PUT /api/users/:id/enable`, `DELETE /api/users/:id` | Disable, re-enable or delete a user. |
| `PUT /api/users/:id/password` | Change a password; changing your own needs `current_password`, an admin reset of another user does not. |
| `GET /api/alerts` | List active alerts. |
| `GET /api/alerts/unacknowledged` | List active unacknowledged alerts. |
| `POST /api/alerts/:id/ack` | Acknowledge an alert. |
| `DELETE /api/alerts/:id` | Soft-delete an alert. |
| `GET /api/metrics` | Latest metrics row per agent. |
| `GET /api/metrics/:id?limit=N` | Metric history for one agent. |
| `GET /api/metrics/:id/series?since=&until=&points=` | One agent's metric history as series for graphs. |
| `POST /api/agents/:id/set_interval` | Persist and queue interval update. |
| `POST /api/agents/:id/set_process_limit` | Persist and queue process limit update. |
| `POST /api/agents/:id/thresholds` | Persist CPU, memory, disk, and network thresholds for one agent. |
| `POST /api/agents/:id/maintenance` | Enter maintenance with reason and expiry metadata. |
| `POST /api/agents/:id/pause` | Queue pause command. |
| `POST /api/agents/:id/resume` | Queue resume command. |
| `POST /api/agents/:id/restart_collectors` | Queue collector restart. |
| `POST /api/agents/:id/disconnect` | Queue graceful disconnect. |
| `POST /api/agents/:id/get_status` | Queue immediate metrics report. |

## Dashboard

Files:

```text
dashboard/src/api.ts
dashboard/src/status.ts
dashboard/src/main.tsx
dashboard/src/App.tsx
dashboard/src/pages/
dashboard/src/components/
dashboard/src/hooks/
dashboard/src/permissions.ts
dashboard/src/models.ts
dashboard/src/styles.css
```

The dashboard is a React + TypeScript + Vite app. It authenticates with the
server API, polls the tenant's approved agents, metrics, pending enrollments, groups, users,
and alerts, maps backend rows into dashboard view models, and provides operator
controls for runtime settings, commands, maintenance, alert handling, and
deletion.

## Alerts and Notifications

Every alert kind (metric transitions from `StatusEngine`, the offline-agent
`Heartbeat` alert, and `LOG_MATCH` alerts) is raised through
`AlertPipeline::raise` (`alert_pipeline.rs`), or `raise_for_transition` for a
metric transition, which stores the status-history row with the alert in one
transaction. Steps 1-5 only read; nothing is written until they pass. In order
it:

1. rejects a severity other than `yellow`, `amber` or `red`;
2. skips the alert while the agent is in maintenance;
3. skips it when a silence matches the agent and indicator. This is the only
   silence check: a rule for an indicator kind (`disk`) also covers its
   per-item indicators (`disk:/`), see `indicators.rs`;
4. optionally de-duplicates: log-match and offline alerts are skipped while an
   unacknowledged alert with the same agent, indicator and severity is open,
   so 100 matching log lines leave one open alert (metric alerts are already
   limited to worsening transitions);
5. attaches the matching runbook URL through the one resolver,
   `resolve_runbook_url` (`runbook.rs`): the agent's own runbook beats a
   generic one, an exact indicator beats its kind beats `*`, and a stored URL
   that is not valid http(s) is skipped. It then stores the alert and queues the
   `notifications.webhook_url` webhook of the agent's tenant (ADR-0018), whose
   payload also carries the agent's `runbook_markdown`.

Once the alert is stored, `raise` reports it as raised. A store error while
preparing its webhook (reading the tenant's `notifications.webhook_url`, building the
payload) is logged and loses only the webhook, so a caller never takes a
stored alert for a failed one and raises it again.

A new alert source builds an `AlertRequest` and calls `raise`; behaviour that
applies to every alert (for example another notification channel or extra
alert fields) is added in that one function.

### Delivery worker

`NotificationWorker` (`notification_worker.rs`) owns a thread
and a bounded queue (256 entries) for each tenant with notifications waiting.
The tenants take turns, one notification each, so a tenant with a backlog or
a webhook that times out delays another tenant by at most one delivery (with
its retries) per turn, and never fills its queue. All the queues together
hold at most 4096; when they are full, the tenant with the longest queue gives
up its oldest notification if that queue is longer than the submitting
tenant's, and otherwise the new notification is dropped, so a flood makes room
only at its own expense. The data plane only
validates the URL (`parse_webhook_url`, unchanged), builds the JSON payload
and calls `submit`, which never blocks: if the tenant's queue is full the
notification is dropped, logged with the tenant and the alert id and counted,
as the C++ server did. This is a known
limitation: the alert itself is stored and shown, but its webhook is lost and
not retried, and the alert is still reported as raised. Delivery that
survives a full queue (or a restart) would need a persisted outbox, a schema
change the C++ server could not read, so it is left for a release that
changes the schema. The worker does the HTTP POST (`webhook.rs`: a small `http://` client on `std::net`, no redirects, no TLS) with 2 s (alerts) or 5 s (reports)
connect, read and write timeouts, treats only a 2xx response as delivered, and
retries a failed alert webhook up to 3 times with a 1 s, then 2 s, backoff.
The connect timeout covers resolving the host name too. The system resolver
cannot be cancelled, so it runs on a thread of its own that the worker stops
waiting for at the timeout; that thread lives until the resolver answers. At
most 4 such lookups run at once: with a resolver that does not answer, a
delivery that finds 4 still running fails at once with a warning instead of
leaving one more thread behind. Every resolved address in a
range `parse_webhook_url` refuses as a literal is dropped before connecting, so
a name that resolves only to such addresses is not sent to
([ADR-0015](adr/0015-webhooks-never-reach-restricted-addresses-by-name.md)). The URL's path and query
are percent-encoded and its fragment dropped as cpp-httplib did, so CR or LF in
a stored URL cannot reach the request line. It
never reads or writes the store; results go back to the server loop, which
records them. Shutdown stops the thread, abandons queued notifications and
joins once the request in flight ends.

### Scheduled reports

Each tenant has its own digest (ADR-0018), covering its own approved agents
and their open alerts. When a tenant's `reports.enabled` is `true`, the server
loop queues its digest to its `reports.webhook_url` once per period, inside
its scheduled UTC hour. A suspended tenant gets none. These are tenant
settings:

| Setting | Default | Meaning |
| --- | --- | --- |
| `reports.enabled` | `false` | `true` turns the scheduled digest on. |
| `reports.webhook_url` | empty | Destination; validated like the alert webhook. |
| `reports.schedule` | `daily` | `daily` or `weekly`. |
| `reports.hour` | `8` | UTC hour of day, 0-23. |
| `reports.day_of_week` | `1` | Weekly only: 0 = Sunday ... 6 = Saturday. |
| `reports.last_sent_ms` | `0` | Written by the server after a 2xx response; read at every tick, so a restart in the scheduled hour does not send a second digest. |

A malformed or out-of-range value falls back to its default. A digest with no
response or a non-2xx status is a failure: the last-sent time is not updated
and it is retried after 1, 2, 4, 8 and then 15 minutes while the hour lasts;
each tenant has its own retry state, so one tenant's failing webhook does not
hold back another's digest. `POST /api/reports/send` still sends the acting
tenant's digest immediately and synchronously on the API thread and returns
`sent: true` only for a 2xx response.

### Offline agents and operator disconnects

The offline scan (once a second) raises a red `Heartbeat` alert for an approved
agent that is disconnected, not in maintenance and has none open. An operator
`DISCONNECT` is deliberate and does **not** alert: when the agent ACKs it, the
server marks the agent operator-disconnected (persisted in the
`agents.operator_disconnected` setting, so it survives a restart) and the scan
skips it. The mark is cleared when the agent next sends any frame, after which
an unexpected loss alerts as usual. The agent is shown as disconnected, not
offline-red, and nothing escalates.

### Commands for disconnected agents

The server cannot reach an agent that is not connected, and commands are not
queued for later. Every route that queues a command (`pause`, `resume`,
`restart_collectors`, `disconnect`, `get_status`, `command`, `set_interval`,
`set_process_limit`) first calls one admission check and answers `409` with
`agent is offline; command not queued` when the agent cannot receive it. The
check changes nothing: no setting is stored and nothing is queued. The
interval and process limit routes, which store the setting before queueing
the command, make the check again once they hold the change lock, so an agent
that went offline while they waited for it gets the same `409`. Route expiry
takes that lock too, so the command they queue under it is sent before the
agent's route can expire. "Can
receive" means the server holds a live route for the agent (it has sent an
authenticated frame since the server started and the route has not expired),
not just the persisted `connected` flag, which survives a restart. `POST
/api/agents/:id/maintenance` still sets maintenance on the server and sends the
`PAUSE` command only to a reachable agent.

The ROUTER socket uses `ZMQ_ROUTER_MANDATORY` and every part of a command is
sent with `dontwait`. A peer whose connection has just closed (`EHOSTUNREACH`)
or a full send queue makes the command undelivered: it is logged and not
recorded as dispatched. A setting stored with an undelivered command still
reaches the agent, which asks for its config when it connects and at every
config poll.

`GET /api/settings` returns the effective `reports_schedule`, `reports_hour`
and `reports_day_of_week`; a malformed stored value reads as its default.
`reports.last_sent_ms` must be one whole non-negative number, otherwise it is
treated as never sent.

## Data Flow

```text
Agent config -> enrollment REQ -> Server enrollment REP with key fingerprint
Agent DEALER -> Server ROUTER
Agent METRICS/HEARTBEAT/CONFIG_REQUEST -> Server
Server CONFIG_UPDATE/COMMAND -> Agent
Agent COMMAND_ACK -> Server
Server REST API -> Dashboard
```

The dashboard talks only to the server API. It never talks directly to agents.

## Data-Plane Liveness And Session Binding

- The ROUTER and each agent DEALER enable ZMTP heartbeats (10 s interval,
  30 s timeout and TTL) and TCP keepalive (`common/zmq_liveness.hpp`, `thewatcher_host::zmq_settings`), so a
  peer that disappears without closing its connection is dropped within about
  30 s. The ROUTER also enables `ZMQ_ROUTER_HANDOVER`, so a reconnecting agent
  replaces a stale connection that still holds its routing id.
- ZAP reports the user id `<agent_id>:<generation>:<z85 key>` for each CURVE
  session. The generation is a number ZAP assigns to every fresh approval of a
  key; removing the key and approving it again gives a new one. The key goes
  last because the Z85 alphabet contains `:`. The server checks the key and
  the generation against the agent's current record and ZAP on every frame, so
  a session opened with a deleted, replaced or re-approved key is ignored,
  even when the same key is approved again.
- Every frame's `agent_id` must have the enrollment format (1 to 64 letters,
  digits, `.`, `_` or `-`), also when CURVE is off; other frames are dropped
  before any lookup or storage (`agent_id.rs`).
- An approved agent that enrolls with a different key gets a "public key
  mismatch" refusal. To rotate a key, delete the agent and approve the new
  enrollment; see `docs/threat-model.md`.
- Invalid UTF-8 in agent-reported strings is replaced with U+FFFD on ingest
  (the lossy decoders in `thewatcher::proto::lossy`). The enrollment length
  checks on hostname and platform run after that replacement, so a name whose
  invalid bytes only fit the limit before replacement is refused rather than
  stored over the limit.
