# Architecture

TheWatcher has four primary runtime pieces: server, agent, common protocol, and
dashboard.

This document describes how the system works. Why it is not built another way,
where that would otherwise be easy to undo by accident, is in the
[architecture decision records](adr/index.md).

## Server

Files:

```text
server/main.cpp
server/server.cpp
server/api.cpp
server/store_sqlite.cpp
server/store_postgres.cpp
server/status_engine.cpp
server/alert_pipeline.cpp
server/offline_alerts.cpp
server/notification_worker.cpp
server/report_generator.cpp
server/zap_handler.cpp
server/config.cpp
```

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
- Persist agents and metrics through `Store`: `SqliteStore` (default) or `PostgresStore` (`DB_TYPE=postgres`).
- Persist users, groups, sessions, status history, alerts, silences, views,
  runbooks, maintenance windows, log matches, and server settings.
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

### Status Engine Lifecycle

The server owns one long-lived `StatusEngine`. Its per-agent state (stale-value
clocks and the anomaly baseline cache, keyed by agent and indicator) therefore
survives from one metrics frame to the next. The engine is only used from the
server's run loop thread. It is built with the server's `AlertPipeline` and
so is destroyed before it. `evaluate_metrics` no longer prunes anything.

Status rules:

- Grey means "no data" (for example a NaN or infinite reading). A transition to
  Grey never raises an alert.
- Blue means maintenance. A transition to Blue never raises an alert.
- Grey and Blue carry no severity when they are the previous state: leaving
  either for Yellow, Amber or Red is a worsening and alerts (after the
  configured consecutive readings), leaving them for Green does not.

### Maintenance State Machine

Manual, timed and scheduled maintenance share one state machine in
`StatusEngine`:

- `enter_maintenance(agent, reason, until_ms, now)` sets the flag, clears the
  agent's active alerts and marks the agent's real indicators Blue: `cpu`,
  `memory` and every indicator already in its status history (`disk:<mount>`,
  `network:<iface>`, `process:<name>`, ...).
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
- Maintenance set by the API (`POST /api/agents/:id/maintenance`, pause) only
  sets the flag; the next tick marks the indicators Blue.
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
`OfflineAlerts` (`server/offline_alerts.cpp`), which marks silent agents
offline and then raises their `Heartbeat` alerts through `AlertPipeline`:

- Base timeout: the `offline_after_seconds` server setting (dashboard Settings,
  10-86400), falling back to the `OFFLINE_AFTER_SECONDS` config value (default
  60) when the setting was never saved. A non-positive config value disables
  offline detection.
- Effective timeout per agent: `max(base, 3 x heartbeat_interval)`. With the
  default 5 s heartbeat the base applies; a 60 s heartbeat gets 180 s, so an
  agent heartbeating on time never flaps offline.
- The saved setting overrides the config value in both directions: a saved
  value of 0 or less disables offline detection, and a saved positive value
  enables it even when `OFFLINE_AFTER_SECONDS` is 0 in the config.
- The same per-agent timeout expires an agent's learned command route when it
  has sent no frame for that long.
- Agents in maintenance are never marked offline.
- An agent an operator disconnected on purpose (#156) is marked offline but
  raises no alert until it sends a frame again.
- A newly offline agent gets one open `Heartbeat` alert, archived when it
  reconnects.

### Data Retention

`run_retention` prunes, per run (hourly, and once at server start):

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
the Windows installer ship the Rust one. FreeBSD and source builds on other
Unix systems use the C++ one. This section describes both.

Files:

```text
agent/main.cpp                  agent-rs/agent/src/{main,app,cli}.rs
agent/config.cpp                agent-rs/thewatcher/src/config.rs
agent/enrollment.cpp            agent-rs/agent/src/enrollment.rs
agent/agent.cpp                 agent-rs/agent/src/runtime.rs
agent/collectors/*              agent-rs/thewatcher/src/collectors/*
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
  limit). Urgent frames are sent before bulk ones, and when a class is full its
  oldest frame is dropped, so while the server is unreachable the oldest bulk
  frames, metrics or log matches, go first. A class with a limit of 0 holds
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

Protocol frames are CBOR-encoded `thewatcher::proto::Frame` values (libcbor
0.13.0). Each frame is a definite-length CBOR array of `[type, agent_id,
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

Commands are defined in `common/commands.hpp` and CBOR-serialised. Metrics are
defined in `common/metrics.hpp`, CBOR-serialised on the wire, persisted as a
CBOR BLOB in the store, and converted to JSON inside `server/api.cpp` (via
`server/api_json.hpp`'s nlohmann adapters) when served to the dashboard.

## Storage

Files:

```text
server/store.hpp
server/store_sqlite.cpp
server/store_sqlite.hpp
server/store_postgres.cpp
server/store_postgres.hpp
```

`Store` is the server storage boundary. `SqliteStore` and `PostgresStore`
(the latter only compiled when PostgreSQL support is enabled at build time;
see [Build Environment](build-environment.md)) both persist:

- agent identity and enrollment state;
- approved/rejected flags;
- connected and maintenance state;
- maintenance reason and optional expiry;
- collection interval and process limit;
- agent and user group membership;
- users, roles, password hashes, and sessions;
- status history and soft-deletable alerts;
- runtime server settings such as thresholds and webhook URL;
- first seen and last seen timestamps;
- metric snapshots;
- silences, saved views, runbooks, maintenance windows, and matched log lines.

Schema migrations are additive and idempotent in both backends:
`SqliteStore::init_schema()` adds missing columns after a column check;
`PostgresStore::init_schema()` uses `ADD COLUMN IF NOT EXISTS` and
`current_schema()`, so the store lives in whichever schema the connection's
`search_path` selects (set it with `options=-csearch_path=myschema` in
`POSTGRES_DSN`; the default is `public`). The PostgreSQL constructor runs the
whole migration and the default-admin bootstrap in one transaction that holds
`pg_advisory_xact_lock`, so server nodes starting together queue behind one
another instead of racing, and a failed start leaves nothing half migrated.
The lock is transaction-scoped on purpose: it also works behind pgBouncer in
transaction pooling mode.

### SQLite and PostgreSQL behave the same

Both backends sit behind the `Store` interface and the same scenario list
(`server_tests/store_test.cpp`) runs against each. Where they used to differ,
the contract is now:

| Behaviour | Both backends |
| --- | --- |
| `get_metrics_in_window` | Newest `limit` rows (default 2,880) in `[since, until]`, oldest first. |
| Limit of 0 or less (`get_metrics`, `get_metrics_in_window`, `list_status_history`, `list_log_matches`) | Returns no rows. |
| Status history, metrics, alerts, agents, silences, log matches, views, runbooks, maintenance windows | Ordered by the documented column, then by id (or agent id), so ties are deterministic. |
| `list_groups`, `list_users` | Byte order of the name (PostgreSQL uses `COLLATE "C"`, not the database collation). |
| `latest_metrics` | One row per agent; the later insert wins a timestamp tie; sorted by agent id. |
| `create_session` with an existing token | Replaces that session. |
| `prune_metrics_before` | Deletes in batches of 5,000 rows, using `metrics(timestamp_ms)`. |

Differences that remain, by design: SQLite stores booleans as integers and
uses `AUTOINCREMENT` ids; PostgreSQL uses `BOOLEAN`/`BIGSERIAL`. SQLite is a
single file written by one process; PostgreSQL is shared by several server
nodes, which is why multi-statement writes and the heartbeat alert insert are
atomic on the database (not only under the in-process mutex).

### PostgreSQL connection recovery

`postgres::Connection` (`server/postgres_raii.hpp`) runs every statement
through `exec`/`exec_params`. A connection found dead before a statement is
reset (`PQreset`, three attempts, 100/200 ms apart) and the statement runs. If
the connection dies during a `SELECT`, the `SELECT` is retried once on the new
connection. A write that dies with the connection is not repeated, because it
may already have been applied: it throws, and the next call reconnects. A
connection lost inside a transaction is never reset mid-transaction; the call
throws, the guard rolls back, and the next call reconnects. After a pgBouncer
restart or failover the server therefore recovers by itself, with at most one
failed write per outage. `PostgresStore::set_statement_hook` is a test seam (unset in production) that lets the tests cut the connection while a statement or transaction is in flight. Add `connect_timeout=5` to `POSTGRES_DSN` so a
black-holed server does not stall a call for the OS default.

### Store threading and transactions

Files: `server/store_synchronized.hpp`, `server/sqlite_raii.hpp`,
`server/postgres_raii.hpp`.

- One database connection per store, and a connection is used by one thread
  at a time. `make_store()` wraps the backend in `SynchronizedStore`, which
  holds a single mutex for the whole of every public call. A transaction
  lives inside one call, so no other call can run inside it. The wrapper
  implements the full `Store` interface: a new pure virtual method that is
  not forwarded there does not compile, so the lock cannot be forgotten. The
  compiler enforces this only for pure virtuals (`= 0`); a virtual with a
  default implementation would not need an override and would run unlocked,
  so every `Store` method is declared pure (today none has a default body)
  and new ones must be too. Each forwarder takes the lock with
  `const auto lock = lock_for_call(__func__);`, and new ones must too. Tests
  can install a lock observer (`set_lock_observer`) that is told, with the
  method's name, when a call has to wait for the lock and when it takes it;
  race tests use it to prove that two calls really overlapped instead of
  inferring it from sleeps. Production installs none and takes the same path
  without the reports: `lock_for_call` tries the lock and, if another call
  holds it, blocks on a new `std::unique_lock`. The mutex is only ever held
  by a `unique_lock`, never by a bare `lock()` or `unlock()`, so it is
  released however the call ends.
  Backends never call back into the wrapper. Tests that construct
  `SqliteStore` or `PostgresStore` directly are single-threaded.
- A method that writes more than one row or statement is atomic. Use the
  RAII guard (`sqlite::Transaction`, `postgres::Transaction`): it begins on
  construction, rolls back on destruction unless `commit()` succeeded, and
  never throws from the destructor, so the original error is kept. Do not
  start a transaction inside another one: share a private helper that does
  not begin its own (see `replace_agent_groups`).
  PostgreSQL runs at READ COMMITTED whatever the DSN, role or database
  default says: `postgres::Connection` sets it as the session default right
  after connecting (this covers single-statement writes such as the login's
  `FOR SHARE` insert), and `postgres::Transaction` begins with
  `BEGIN ISOLATION LEVEL READ COMMITTED`. The store's compare-and-swap updates
  and row locks rely on READ COMMITTED re-checking a row after waiting for its
  lock; under REPEATABLE READ or SERIALIZABLE (for example `options=-c
  default_transaction_isolation=serializable` in the DSN) those waits would
  end in serialization errors.
  Transactions that lock both a `users` row and a `sessions` row take the
  `users` row first: a disable, an admin reset and a self-service password
  change (whose UPDATE locks the user and which then locks the caller's
  session `FOR SHARE`, so a sign-out on another node cannot delete it before
  the change commits). A sign-out locks only its `sessions` row, and the
  expired-session purge takes only rows no one else holds
  (`FOR UPDATE SKIP LOCKED`), leaving the rest to a later purge. Keep that
  order in new code so these cannot deadlock.
- A store method that judges time inside a transaction takes a `WallClock`
  (`std::function<int64_t()>`, milliseconds since the epoch) rather than a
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
- Read paths throw on a database error. `sqlite::step_row` returns false only
  for `SQLITE_DONE`; "no rows" is never the result of a busy or failing
  statement. SQLite waits up to 5 seconds for a lock (`busy_timeout`).
- Never rewrite a whole agent row from a snapshot. Use the narrow setters
  (`touch_agent`, `set_agent_collection_interval`,
  `set_agent_heartbeat_interval`, `set_agent_process_limit`,
  `set_agent_collector_config`, `set_agent_runbook`, `set_agent_maintenance`,
  `set_agent_thresholds`, `set_agent_description`) or, for the configure
  modal, `save_agent_configuration`, which applies every field and the group
  memberships in one transaction. `upsert_agent` is for enrollment only.
- Database handles and statements are owned by RAII types
  (`sqlite::Connection`, `sqlite::Stmt`, `postgres::Connection`).

## REST API

Implemented in `server/api.cpp`. The complete route list with roles, request
and response shapes, error codes and input limits is in [api.md](api.md); the
table below is a summary of the main endpoints.

| Endpoint | Purpose |
| --- | --- |
| `POST /api/login` | Create an authenticated session (the store keeps only the SHA-256 of its token). |
| `POST /api/logout` | Delete the current session. |
| `GET /api/session` | Return the current session. |
| `GET /api/agents` | List approved agents and runtime state, including `ip_address`. |
| `GET /api/pending-enrollments` | List pending enrollment records, including `ip_address`. |
| `POST /api/agents/:id/approve` | Approve enrollment, assign groups, and add the agent key to ZAP. |
| `POST /api/agents/:id/reject` | Reject enrollment and remove the key from ZAP. |
| `POST /api/agents/:id/groups` | Replace an approved agent's group memberships. |
| `DELETE /api/agents/:id` | Delete the agent and its metrics. |
| `GET /api/groups` | List groups. |
| `POST /api/groups` | Create a group. |
| `GET /api/users` | List users. |
| `POST /api/users` | Create a user with role and groups. |
| `PUT /api/users/:id` | Change a user's role and/or groups (`{"role": ..., "group_ids": [...]}`; send only what changes). |
| `PUT /api/users/:id/disable`, `PUT /api/users/:id/enable`, `DELETE /api/users/:id` | Disable, re-enable or delete a user. |
| `PUT /api/users/:id/password` | Change a password; changing your own needs `current_password`, an admin reset of another user does not. |
| `GET /api/alerts` | List active alerts. |
| `GET /api/alerts/unacknowledged` | List active unacknowledged alerts. |
| `POST /api/alerts/:id/ack` | Acknowledge an alert. |
| `DELETE /api/alerts/:id` | Soft-delete an alert. |
| `GET /api/metrics` | Latest metrics row per agent. |
| `GET /api/metrics/:id?limit=N` | Metric history for one agent. |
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
server API, polls approved agents, metrics, pending enrollments, groups, users,
and alerts, maps backend rows into dashboard view models, and provides operator
controls for runtime settings, commands, maintenance, alert handling, and
deletion.

## Alerts and Notifications

Every alert kind (metric transitions from `StatusEngine`, the offline-agent
`Heartbeat` alert, and `LOG_MATCH` alerts) is raised through
`AlertPipeline::raise` (`server/alert_pipeline.cpp`). In order it:

1. rejects a severity other than `yellow`, `amber` or `red`;
2. skips the alert while the agent is in maintenance;
3. skips it when a silence matches the agent and indicator. This is the only
   silence check: a rule for an indicator kind (`disk`) also covers its
   per-item indicators (`disk:/`), see `indicators.hpp`;
4. optionally de-duplicates: log-match and offline alerts are skipped while an
   unacknowledged alert with the same agent, indicator and severity is open,
   so 100 matching log lines leave one open alert (metric alerts are already
   limited to worsening transitions);
5. attaches the matching runbook URL through the one resolver,
   `resolve_runbook_url` (`server/runbook.cpp`): the agent's own runbook beats a
   generic one, an exact indicator beats its kind beats `*`, and a stored URL
   that is not valid http(s) is skipped. It then stores the alert and queues the
   `notifications.webhook_url` webhook, whose payload also carries the agent's
   `runbook_markdown`.

A new alert source builds an `AlertRequest` and calls `raise`; behaviour that
applies to every alert (for example another notification channel or extra
alert fields) is added in that one function.

### Delivery worker

`NotificationWorker` (`server/notification_worker.cpp`) owns a `std::jthread`
and a bounded queue (256 entries). The data plane only validates the URL
(`parse_webhook_url`, unchanged), builds the JSON payload and calls `submit`,
which never blocks: if the queue is full the notification is dropped and
logged. The worker does the HTTP POST with 2 s (alerts) or 5 s (reports)
connect, read and write timeouts, treats only a 2xx response as delivered, and
retries a failed alert webhook up to 3 times with a 1 s, then 2 s, backoff. It
never reads or writes the store; results go back to the server loop, which
records them. Shutdown stops the thread, abandons queued notifications and
joins once the request in flight ends.

### Scheduled reports

When `reports.enabled` is `true`, the server loop queues a digest to
`reports.webhook_url` once per period, inside the scheduled UTC hour:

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
and it is retried after 1, 2, 4, 8 and then 15 minutes while the hour lasts.
`POST /api/reports/send` still sends immediately and synchronously on the API
thread and returns `sent: true` only for a 2xx response.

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
check changes nothing: no setting is stored and nothing is queued. "Can
receive" means the server holds a live route for the agent (it has sent an
authenticated frame since the server started and the route has not expired),
not just the persisted `connected` flag, which survives a restart. `POST
/api/agents/:id/maintenance` still sets maintenance on the server and sends the
`PAUSE` command only to a reachable agent.

The ROUTER socket uses `ZMQ_ROUTER_MANDATORY` and every part of a command is
sent with `dontwait`. A peer whose connection has just closed (`EHOSTUNREACH`)
or a full send queue makes the command undelivered: it is logged and not
recorded as dispatched.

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
  30 s timeout and TTL) and TCP keepalive (`common/zmq_liveness.hpp`), so a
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
  before any lookup or storage (`server/agent_id.hpp`).
- An approved agent that enrolls with a different key gets a "public key
  mismatch" refusal. To rotate a key, delete the agent and approve the new
  enrollment; see `docs/threat-model.md`.
- Invalid UTF-8 in agent-reported strings is replaced with U+FFFD on ingest
  (`server/ingest_sanitize.hpp`).
