# Changelog

All notable changes to TheWatcher are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [0.13.0] - 2026-12-10

### Added

- **A light for logged-in users.** Agents report who is logged in, and every
  host has a Logins light: green when no one is, red when one or more users
  are. The alert names them, with the terminal and the address they came from
  (`1 user logged in: alice (pts/0 from 192.0.2.1)`), and a user who logs in
  while the light is already on raises an alert of their own. The number of
  users for each status, the readings a login must last, and whether logins
  are watched at all are set per host in Configure (`collector_config.logins`).
  An agent from before this release shows a grey light until it is upgraded.
- **A page for each host, with graphs.** Clicking a host in Monitoring opens a
  page with a graph of everything measured on it: CPU, load, memory, swap,
  disks, network interfaces, watched processes, logged-in users, and when it
  was reporting. The time frame is the last hour to the last 90 days, or any
  two times up to 366 days apart. Each graph shows the average, 95th
  percentile, lowest and highest reading and the configured limits, so a limit
  can be set from what is normal for that host. The arrow beside a host's name
  still expands its row. The graph of a watched process needs an upgraded
  agent, which reports the watches each snapshot looked for.
- `GET /api/metrics/:id/series?since=&until=&points=` answers an agent's
  metric history as series ready to draw.
- **An agent config to fill in.** Installed without a server address, the Linux
  agent packages now put `/etc/thewatcher-agent/TheWatcherAgent.conf` in place with
  a placeholder for the two values a first start needs, the server's address and
  the enrollment token. The service starts once both are filled in
  ([ADR-0025](docs/adr/0025-the-linux-packages-install-an-agent-config-to-fill-in.md)).
- `--log-dir <path>` for the server and the agent: the directory of the log file.
- Tenants. Every user, agent, silence, maintenance window, runbook and view
  belongs to one tenant, and an alert to its agent's tenant. A user sees and
  changes only their own tenant's records; a request that names another
  tenant's record is answered `403`, an unknown id `404`. The global tenant
  (id 1, "Global") holds the built-in admin `thewatcher`
  ([ADR-0018](docs/adr/0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)).
- **Each tenant has its own settings** (ADR-0018): its alert webhook, offline
  timeout, escalation timeout and scheduled report, with its own schedule and
  report webhook. `GET` and `PUT /api/settings` and `POST /api/reports/send`
  act in the tenant the request acts in, for its operators and admins (and
  global operators and admins working in it); webhook URLs stay admin-only,
  masked for operators. An alert goes to its agent's tenant's webhook, a
  tenant's digest covers only its own agents and alerts, and each tenant's
  agents go offline and its alerts escalate by its own timeouts. A tenant
  that saved no offline timeout uses the server config's
  `OFFLINE_AFTER_SECONDS`. A suspended tenant's alerts are not escalated and
  it gets no digest. Changes are audited as `settings_update`, naming the keys
  but never a URL. The dashboard's Settings page is offered in every tenant to
  its operators and admins and says which tenant it changes.
- `GET` and `PUT /api/control/settings` hold the retention periods, which still
  cover the whole server, for global admins; the dashboard's Control Panel has
  a Retention form. Changes are audited as `server_settings_update`.
- **Each tenant enrolls agents with its own token**
  ([ADR-0021](docs/adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)).
  Every tenant has one token (48 hexadecimal characters) in the database, the
  global tenant's made with the database, and the token in a request decides
  which tenant a new agent joins. A request with no token, an unknown token
  or a suspended tenant's token is refused as `invalid enrollment token`, and
  no setting turns the check off; a token regenerated, or a tenant suspended,
  while a request is under way creates nothing. An approved agent presenting its approved
  key is answered approved whatever token it sends, so regenerating a token
  does not cut off running agents; while its tenant is suspended it is told
  to wait, and keeps asking. A pending or rejected agent asking with another
  tenant's token is refused with a message saying it must be deleted in its
  own tenant first; records never move between tenants. Each tenant holds up
  to 1,000 pending agents, which was the limit for the whole server.
- `GET /api/enrollment-token` answers the acting tenant's `{token,
  created_at}` and `POST /api/enrollment-token` replaces it and answers the
  new one, for the tenant's admins and global admins working in it. Both are
  `Cache-Control: no-store`; the replacement is audited as
  `enrollment_token_regenerate`, without the token.
- The dashboard's Agents page has an Enrollment token panel above Pending
  Enrollments, for admins: the token is masked until Show, Copy puts it on the
  clipboard, and Regenerate asks first.
- `TheWatcherServer --print-enrollment-token [--config <path>]` prints the
  global tenant's token from the database and exits, for headless installs;
  run it as the service account. It creates nothing: without a config, or
  before the server has set its database up, it fails and says so. The
  release smoke tests and the agent's end-to-end test read the token with it.
- A user of the global tenant works in another tenant by naming it in the
  `X-TheWatcher-Tenant` request header: lists and changes then cover that
  tenant, at the user's own level, and the audit line ends in `tenant=<id>`.
  Anyone else naming a tenant other than their own gets `403`, before anything
  says whether it exists; a value that is not a tenant id is `400`. Your own
  password and `GET /api/session` do not read the header, so they stay yours
  whatever it holds, and Control Panel answers only in the global tenant. A request may name the session it was made under in
  `X-TheWatcher-Session` (the `session_id` that `POST /api/login` and
  `GET /api/session` now answer, with `user_id`), and is refused with `412`
  when the cookie now holds another session, even the same user's (sign-in
  and sign-out do not check it): the dashboard sends it with every request
  made while signed in except sign-out and its reads of `GET /api/session`,
  which ask who is signed in now, so none of those goes out under a session
  signed in from another tab since, and a `412` makes the tab read the session
  again as if the other tab had said so. A sign-out ends whatever session the
  cookie holds then.
- Tenants through the API: `GET /api/tenants` (every tenant with its agent and
  user counts for a global user, their own for anyone else), and for global
  admins `POST /api/tenants {name, admin_login}`, which creates the tenant, its
  three groups and its first admin and answers the admin's generated password
  once, `PUT /api/tenants/:id {name}`, `POST /api/tenants/:id/suspend`,
  `POST /api/tenants/:id/resume` and `DELETE /api/tenants/:id`. A tenant's first
  admin must change that password at the first sign-in. Suspending a tenant
  signs its users out and stops them signing in, with or without a new
  password; cuts its agents off, holding their keys in ZAP so that new
  connections are refused (a server restarted meanwhile does not load the
  keys at all, which refuses them as well), dropping every frame they send,
  with CURVE or without, and sending them no command: a command to one of
  them is refused with `409`, and one queued before the suspension is never
  sent; and refuses approvals of its agents. Its agents' silence raises no
  offline alert while it lasts. Resuming accepts the keys again, an agent's
  connection kept open through the suspension delivers again without
  reconnecting, and the agents still counted as connected get a full offline
  timeout from the resume before they can count as offline. Only a suspended tenant with
  no agents is deleted, and the global tenant is never suspended or deleted.
  Audited as `tenant_create`, `tenant_rename`, `tenant_suspend`,
  `tenant_resume` and `tenant_delete`.
- `GET /api/control/agents` and `GET /api/control/users` list every agent and
  user on the server with its tenant's id and name, for Control Panel (global
  admins).
- The dashboard's tenant picker: a user of the global tenant chooses the
  tenant to work in from the top bar, left of the sync time. The dashboard is
  rebuilt for that tenant, so nothing from the one left behind stays on
  screen, and a banner says where changes apply. Global admins also get
  Control Panel there: create a tenant (its first admin's generated password
  is shown once, with a Copy button, even if you have moved on by the time it
  is created), rename, suspend, resume and delete tenants, and list every
  agent and user on the server, each opened in its own tenant. The picker's
  list is read again every 15 seconds, and an action of several requests,
  such as Acknowledge & Archive, stays in the tenant and the session it
  started in. Two tenants created one after the other each show their own
  password dialog.
- `POST /api/groups/:id/members {user_id}` and
  `DELETE /api/groups/:id/members/:user_id` put a user in one of their
  tenant's groups and take them out of one (admin). Both are audited
  (`group_member_add`, `group_member_remove`).
- The dashboard has a Groups tab for the tenant's admins
  ([ADR-0019](docs/adr/0019-permissions-come-from-three-built-in-groups-in-each-tenant.md)).
  It shows one group at a time: the tenant's users outside it on the left and
  its members on the right. A click on a user moves them, with one request
  for that one user, so two admins changing the same group do not undo each
  other's changes. The tab does not offer what the server refuses (viewer
  from a user with no other group, the built-in admin or the tenant's last
  enabled admin out of admin) and says why on the user's row, and it says
  when removing a user's only group puts them in viewer. Taking yourself out
  of admin asks first, and the dashboard then shows your new level.
- Log monitors can read the systemd journal on Linux and Windows Event Log
  channels, as well as files. A monitor has a `source` (`file`, `journal` or
  `eventlog`); a journal monitor names a unit and reads what `journalctl -u`
  shows for it, and an Event Log monitor names an Admin or Operational
  channel such as `System` or `Microsoft-Windows-Sysmon/Operational`. Each entry is matched as one line,
  `[err] nginx: ...` or `[Error] 7031 Service Control Manager: ...`, so a
  pattern can match on the priority, level or event id. The dashboard's Log
  Watches table has a Source column. As with files, a new monitor starts at
  the newest entry, and matches are capped per tick.
- Agent allowlists `LOG_ALLOWED_JOURNAL_UNITS` and `LOG_ALLOWED_EVENT_CHANNELS`
  (comma separated), beside `LOG_ALLOWED_DIRS`. Each source stays disabled
  until its allowlist is set, and the server cannot change them. The Linux
  agent needs the `systemd-journal` group to read the journal; the unit file
  shows how to add it.
- The Linux agent loads libsystemd when the first journal monitor runs, so it
  still starts where there is none, and only its journal monitors are skipped
  ([ADR-0017](docs/adr/0017-the-agent-loads-libsystemd-at-runtime-to-read-the-journal.md)).

### Changed

- **The Linux packages log to `/var/log`**, in `/var/log/thewatcher/` and
  `/var/log/thewatcher-agent/`, instead of beside the config in `/etc`. An upgrade
  moves the existing log files. A unit whose `ExecStart` you overrode keeps its old
  place until you add `--log-dir` to it.
- **A database from an earlier release is refused.** The server starts only
  from an empty database or one 0.13.0 made, and stops with a message that
  says so otherwise, leaving the database untouched. The database now records
  its schema version (4: each tenant's settings are in `tenant_settings`), so
  a database made by an earlier 0.13.0 development build or by a newer
  release is refused the same way. Point `DB_PATH` at a new
  file, or `POSTGRES_DSN` at an empty schema, sign in as `thewatcher` with the
  new generated password, and enroll the agents again
  ([ADR-0023](docs/adr/0023-the-multi-tenant-release-starts-from-an-empty-database.md)).
- Permissions come from three built-in groups in each tenant, `viewer`,
  `operator` and `admin`, in place of roles. A user's level is the highest of
  their groups, read with the session on every request, so a change of groups
  applies to the next request. Inside their tenant the levels have the rights
  the global roles had over the whole server
  ([ADR-0019](docs/adr/0019-permissions-come-from-three-built-in-groups-in-each-tenant.md)).
  A user taken out of their last group is put in `viewer`; taking `viewer`
  from a user who has no other group, taking the tenant's last enabled admin
  out of `admin`, disabling or deleting them, and taking `thewatcher` out of
  `admin` are refused with `409`.
- Users sign in with an email address
  ([ADR-0020](docs/adr/0020-users-sign-in-with-an-email-address.md)).
  `POST /api/login` takes `login` in place of `username`, and it and
  `GET /api/session` answer `{login, level, tenant_id, global}`. A login is
  found without regard to capitals, is unique on the whole server, and the
  sign-in throttle counts by its lower-cased form. `POST /api/users` takes
  `{login, password, group}`: an email address of at most 254 bytes, and the
  user's first group (`viewer` when left out). `thewatcher` keeps its name.
  Users listed by the API carry `login`, `level` and `group_ids`.
- Saved views are private to their owner or, when public, shared with the
  whole tenant. A view names only its tenant's agents (another tenant's agent
  is `400`). Its owner edits and deletes it at any level, so a viewer keeps a
  view made while they were an operator, and any operator or admin of the
  tenant does so when it is public. Only an operator or admin may make a
  private view public. View JSON has `owner_login` in place of
  `owner_username` and no `group_id`.
- A `*` silence or maintenance window and a generic runbook cover the agents
  of their own tenant only. Operators may now create and delete `*` silences
  and windows; generic runbooks need an admin, as do log monitors.
- `POST /api/agents/:id/approve` takes no body. A public key is still bound
  to one approved agent across all tenants
  ([ADR-0022](docs/adr/0022-tenants-share-the-servers-one-curve-key.md)).
- An unknown agent id is `404` for every user; a group user used to get
  `403`.
- The retention periods moved from `/api/settings` to
  `/api/control/settings`, and from the dashboard's Settings page to Control
  Panel: they cover the whole server, and only global admins change them (a
  global operator used to). `PUT /api/settings` answers `400` for a retention
  field, naming the route to use. `PUT /api/control/settings` answers `400`
  with the allowed range for a period outside it (1 to 365 days for metrics,
  1 to 3650 for the others); the C++ server answered a generic `500`.
- `PUT /api/settings` refuses a webhook URL the server would never send to
  (`400`): one that is not plain `http://`, carries credentials, or names a
  loopback, private, link-local or other restricted host. Such a URL used to
  be saved and then skipped at every alert. Every tenant's webhooks are held
  to this rule, and to ADR-0015's check of the addresses a name resolves to
  ([ADR-0024](docs/adr/0024-every-tenants-webhooks-stay-off-internal-addresses.md)).
- Audit log fields hold 256 bytes, up from 128, so a login of the longest
  allowed length is never cut. A longer value is cut to 253 bytes and ends in
  `...`, so a field is never longer than 256 bytes.
- The dashboard signs in with an email address, creates users with a starting
  group, shows each user's level and groups and each view's owner, and no
  longer has group filters or pickers for agents and views.
- `LogMonitorConfig` on the wire has two more elements, `source` and `target`.
  Older agents and the C++ agent (FreeBSD) read the first five and skip
  journal and Event Log monitors, which the server sends with an empty path;
  an older server's five-element monitor is a file monitor. The REST API
  refuses a journal or Event Log monitor with a path, a file monitor with a
  target, an unknown source and a unit or channel name outside the allowed
  characters (`400`).
- The agent's warning for a log source whose allowlist is unset now names the
  source: `Log monitoring of files disabled: LOG_ALLOWED_DIRS is not configured`.
- An admin's reset of another user's password now makes that user choose a
  new password at their next sign-in, as a new tenant's first admin must, so
  the admin never knows the password the account goes on with. The Users
  page's password dialog says so.
- `POST /api/agents/:id/command` refuses SET_INTERVAL, SET_PROCESS_LIMIT,
  PAUSE and RESUME with 400 naming the route to use. Sent raw, they changed
  the agent without the maintenance, interval or process limit the dedicated
  routes store, so the dashboard showed a state the agent no longer had.
- Each tenant now has its own notification queue of 256 (4096 in all; when
  that is full the longest queue gives way first), and the worker takes the
  tenants in turn. One tenant's flood of alerts or dead webhook no longer
  fills the queue other tenants' alert webhooks and digests wait in, nor makes
  them wait behind its backlog. A queued digest given up this way is reported
  as a failed delivery, so it is retried like any other.

### Removed

- The server config's `ENROLLMENT_TOKEN`, and the token `--init-config`
  wrote into it (ADR-0021). A config that still sets it starts, with a warning
  that says where each tenant's token is now; the value is ignored. Agents
  keep their own `ENROLLMENT_TOKEN` and `--enrollment-token`, which now carry
  their tenant's token, and the installers' messages and the Windows wizard
  say where to find it instead of calling it optional.
- The six roles (`global_admin`, `global_operator`, `global_viewer`,
  `group_admin`, `group_operator`, `group_viewer`) and the older names
  `admin`, `operator` and `viewer` as roles.
- Agent groups: `POST /api/agents/:id/groups`, `group_ids` in agent JSON, in
  approval and in the collector configuration save, and the overview's group
  filter.
- `POST /api/groups` (groups are built in) and `PUT /api/users/:id` (a user's
  level comes from their groups). Both answer `404`.
- The schema migrations of earlier releases, including the one that hashed
  stored session tokens.

### Fixed

- The C++ agent's log rotation. After a rotation failed (for example while
  another program had the log open on Windows), the agent waited until the
  file grew by a further size limit before trying again, and it kept that
  point after the limit or the log file changed. Changing either now resets
  it, so the limit the config file sets at startup applies from the next
  write.
- The dashboard's top bar no longer makes the page scroll sideways on a
  window narrower than the bar's contents (about 1150 pixels): the user's side
  of the bar wraps onto a second row under the page tabs.
- Readings that alternate between two bad levels (say CPU at 96%, 91%, 96%
  with three readings required) now confirm the least severe of them. Before,
  each change of level started the count again, so the indicator could stay
  Green with no alert for as long as the readings kept alternating.
- A first status that is already a problem (a new agent's full disk, a
  watched process already down) raises an alert, as a worsening from Grey.
  With the default of one reading it used to be stored without one.
- One tenant's scheduled-digest bookkeeping failing no longer stops the other
  tenants' digests until a restart.
- A PostgreSQL URI whose password holds an unencoded `?` has the password
  masked in debug logs too.
- Deleting a user deletes their private views, which nobody else could see,
  change or delete. Public views stay with the tenant.
- PostgreSQL lists agents with the same last-seen (or first-seen) time in
  byte order of their ids, as SQLite does, and locks the views it rewrites
  when an agent is deleted.
- A log monitor may no longer use a built-in indicator's name (`cpu`,
  `disk:/`, `Heartbeat` and so on): its alerts were taken for the built-in
  ones, so one called `Heartbeat` stopped the agent's offline alerts.
  A saved log monitor that newer checks refuse is let through when it is sent
  back unchanged, so other settings can still be saved, and when it is only
  turned off; turning it back on checks it.
- A full bulk queue in either agent now drops queued metrics snapshots
  before log matches, and drops a new snapshot rather than a log match: a
  dropped match is never sent again, while the next interval brings new
  metrics. A burst of matches used to push the interval's metrics out, or the
  metrics the oldest match. The agents also log when frames are dropped.
- The C++ agent keeps its CURVE keys one pair when the config holds only one
  of them, as the Rust agent does, and drops a malformed server message
  instead of waiting, with no way to stop, for a part that never comes.
- The dashboard's Configure dialog offers unconfigured disks and interfaces
  enabled only when the server already checks them, so saving an unrelated
  change no longer starts checking a down interface (and alerting Red). With
  none of a kind saved, the rows go back empty unless one is edited, so the
  server keeps choosing (an interface down at the time is checked once up).
- Bulk Acknowledge in the dashboard acknowledges only the open alerts of the
  selection, keeping who acknowledged the others, when, and their note.
- Smaller dashboard fixes: a saved agent description follows later changes
  again (the box shows what was saved until the agents load again after the
  save), Delete is not offered on an all-agents runbook to non-admins, a view
  is editable by its owner's user id (as the server judges), only rows on
  screen count towards the live detail rows, and the webhook fields suggest
  an `http://` URL, which is what the server accepts.
- Resume works for an offline agent: it leaves maintenance at once, and the
  agent is sent RESUME when it is next heard from. It answered 409 before, so
  an agent paused by an operator stayed in maintenance until it reconnected.
- An agent paused by maintenance started from the API stayed paused after a
  timed maintenance expired or a window that took it over ended, while the
  dashboard showed it out of maintenance: nothing sent it RESUME. It is now
  sent one, and sent it again until it acknowledges one, including after a
  lost connection. The server holds this in memory, so a restart forgets it.
  Only an ACK of a RESUME sent for the current maintenance ending settles it,
  and deleting the agent drops it. One agent's failing step in the
  maintenance pass no longer stops the pass for the others.
- "Send report now" (`POST /api/reports/send`) sent a suspended tenant's digest
  when a global admin working in it asked; it answers 409, as the schedule
  skips the tenant.
- `--install-service` with a relative `--config` path (server, Rust agent and
  C++ agent on Windows) registered that relative path, which the service then
  read from the system directory. It is stored as the absolute path it names.

### Security

- The log-pattern check (#169) now also refuses overlapping unbounded
  quantifiers that only a group, an optional atom, an anchor or a look-ahead
  stood between, such as `(.*)(.*)(.*)z`, `.*x?.*z`, `.*\b.*z` and
  `.*(?=x).*z`. Each of these is as slow as `.*.*.*z` in `std::regex`: over
  a second on a 200-character line without a match, growing with the fourth
  power of the length, which holds the C++ agent's collection thread. It
  also reads POSIX classes such as `[[:alpha:]]` as one atom, so
  `[[:alpha:]]+[[:alpha:]]+x` is refused like `a+a+x`. The server, the Rust
  agent and the C++ agent apply the same rule. A saved pattern of this kind
  is now skipped by the agent with a warning: change it to one without the
  overlap, for example `ERROR.*disk` in place of `ERROR\s*(.*)disk`.
- The dashboard builds with Vite 8.3.8 in place of 8.3.5, whose development
  server could be made to run code when reachable over the network
  (GHSA-p4f5-76q4-ffq7). The dashboard's `npm run dev` binds 127.0.0.1, and
  the served dashboard is a static build that never ran it. Rolldown,
  PostCSS and their dependencies move up with it.
- The dashboard's build now uses semver 6.3.2 in place of 6.3.1, which had
  a regular-expression denial of service in range parsing
  (GHSA-rfgr-cjwv-66j6). It reaches the build through Babel, which the
  dashboard's React plugin for Vite uses; the served dashboard never ran it.

## [0.12.0] - 2026-12-08

### Changed

- The server is rewritten in Rust (`server-rs`, docs/rust-server.md), a
  direct replacement for the C++ server on Linux and Windows: the same
  `TheWatcherServer` binary name, `TheWatcherServer.conf` keys, command-line
  options, exit codes, Windows service, REST API (paths, JSON, status codes,
  messages, roles and group scopes), wire protocol, CURVE/ZAP rules and database
  schema, so a SQLite or PostgreSQL database written by the C++ server opens
  unchanged and existing password hashes stay valid. Sessions stay valid for a
  database a 0.9.0 or later server used; an older one has them cleared once,
  as upgrading the C++ server to 0.9.0 did. The Linux
  packages and the Windows installers ship it
  ([ADR-0010](docs/adr/0010-the-server-is-written-in-rust-for-linux-and-windows.md)).
  PostgreSQL support is the Cargo feature `postgres`, which links the system
  libpq so a `POSTGRES_DSN` means what it meant before
  ([ADR-0011](docs/adr/0011-the-rust-server-reaches-postgresql-through-libpq.md));
  Linux builds enable it and Windows builds do not, as before. Passwords,
  hashes and tokens use libsodium as before
  ([ADR-0012](docs/adr/0012-the-rust-server-uses-libsodium-for-passwords-hashes-and-tokens.md)).
  The REST API runs on hyper with cpp-httplib's timeouts and limits, tighter
  in a few places listed below
  ([ADR-0013](docs/adr/0013-the-rust-servers-rest-api-runs-on-hyper-with-cpp-httplibs-limits.md)).
  The C++ server's tests are ported scenario by scenario (GIVEN/WHEN/THEN),
  including the role-by-route authorization matrix (#71); end-to-end tests run
  the Rust agent and the C++ agent against it.
- Where the Rust server behaves differently from the C++ one:
  - Enrollment checks the hostname and platform lengths after invalid UTF-8 has
    been replaced (#56), so a name with invalid bytes that fits only before
    replacement is refused instead of being stored over the limit.
  - A store read that fails is reported as an error where the C++ took it for
    "no rows", and a value with an interior NUL is refused instead of being
    cut short. Text an agent sends (a log line, a path, a status message) keeps
    a NUL as U+FFFD instead, so a binary log line still raises its alert.
  - The scheduled report orders agents that tie in a top-5 list by agent id.
  - A malformed stored `agents.operator_disconnected` value is read as empty,
    but a store error reading it stops the server from starting, where the C++
    server read that as empty too and alerted on agents disconnected on purpose.
  - A new database gives the built-in admin `thewatcher` a generated password
    (120 random bits) instead of the published `look_at_me`. `--init-config`
    writes it to `initial-admin-password.txt` beside a new server config whose
    database does not exist yet (a `--db-path` naming a directory is refused),
    and a server that creates its database with no such file writes one there
    itself, created only if absent so that servers sharing the file agree on
    it; the output and the log name the file, never the password.
    `--init-config` writes the password before the config, so a failure leaves
    neither and a rerun writes both, and the server deletes the temporary files
    of a password write that was stopped part way. The Linux server
    packages print it in a banner after all of their setup's other messages,
    even when a later step failed, and the Windows server installer shows it, selected
    for copying, on a page of its own after installing. The file is owner-only
    and is deleted once the password has been changed
    ([ADR-0016](docs/adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)).
  - That generated password, while the admin still has it, and the published
    `look_at_me`, for any account an older database left with it, open no
    session: a login with either is answered 403 with
    `password_change_required`, and the dashboard then asks for a new password
    and signs in with it (`new_password`, which replaces the password and ends
    the account's other sessions in one transaction). Accounts that kept the
    default password are asked at their next sign-in; the database schema is
    unchanged
    ([ADR-0014](docs/adr/0014-the-default-password-opens-no-session.md)).
  - A webhook whose host name resolves only to restricted addresses
    (loopback, private, link-local such as `169.254.169.254`, and the other
    ranges refused as literals) is not sent, and a warning names the host; a
    name with public addresses too is reached through those only. The C++
    server checked how the host was written and connected to whatever the name
    resolved to. An internal webhook receiver reached by name needs a public
    address after the upgrade
    ([ADR-0015](docs/adr/0015-webhooks-never-reach-restricted-addresses-by-name.md)).
  - `POST /api/login` from another origin is refused with 403 (login CSRF);
    the session cookie is matched by its exact name, not as a suffix of
    another cookie's; two `Content-Type` headers are 415; stored text with a
    NUL character is 400, as is a runbook `agent_id` with one; a path segment
    with an encoded NUL (`%00`) matches no route (404) instead of reaching the
    store; silence and runbook indicators may be 256 bytes
    (was 64); a runbook URL with an invalid bracketed IPv6 host is refused.
  - `PUT /api/settings` validates every field before storing any, in one
    transaction, and a user is created with its groups in one transaction.
    Approving, deleting and configuring agents (their thresholds included)
    and changing views hold one lock across their check and write, so
    concurrent requests cannot bind one CURVE key to two agents or overwrite
    each other's changes. Every change of access (creating a user, a user's
    role, groups, account or password, an agent's groups) takes that lock,
    and so does every route that checks the caller's access and then writes
    (agents, commands and maintenance, alerts, silences, maintenance windows,
    runbooks, settings, groups, views and users): each checks the caller's
    access again under it, so nothing is written on access revoked while a
    request waited for the lock. Interval and process limit changes also
    admit their command again under it, and command routes expire only under
    it, so an admitted command is sent before its agent's route can expire.
  - With offline detection off, an agent's command route still expires after
    three heartbeat intervals without a frame, so commands for a silent agent
    are refused with 409 instead of being sent to a dead route. Routes also
    expire when the offline scan fails or the settings cannot be read (with
    the setting last read), follow a heartbeat interval changed while the
    agent is silent, and never time out in under three seconds.
  - Entering maintenance sets the flag and clears active alerts in one
    transaction, a status transition is stored with its alert in one
    transaction (a failed alert is raised by the next reading instead of being
    lost), Blue marking for maintenance is retried, and SQLite creates the
    default admin in one transaction. A stored alert whose webhook cannot be
    prepared is still reported as raised; only the webhook is lost.
  - Interface rates are added without wrapping, confirmation counts saturate
    and the process Amber threshold is worked out in 64 bits, so out-of-range
    readings or settings cannot turn red into green or panic.
  - PostgreSQL BYTEA values are decoded with libpq's `PQunescapeBytea`, so
    metrics read correctly under `bytea_output=escape` too.
  - One deadline covers a whole webhook delivery, from name resolution to the
    status line; the C++ server waited for the resolver without a limit and
    gave each address, and each read, the whole timeout, so a receiver
    answering a byte at a time held the delivery thread. Webhooks also refuse
    `192.0.0.0/24`, Teredo (`2001::/32`) and the `3fff::/20` documentation
    range, as literals and as resolved addresses. At most 4 webhook name
    lookups run at once, so a resolver that never answers cannot pile up
    threads: while 4 are waiting, a webhook to a host name fails at once.
  - Webhook URLs are masked in log lines, and `PASSWORD=` in a PostgreSQL
    connection string is redacted whatever its case, as is the password of a
    URI whose scheme is in capitals. A URI's password is also hidden when its
  user name holds an `@`, and when the user-info and query passwords run into
  each other (`tw:pw?password=x@db`) both are hidden.
  - The server does not start when its notification worker thread cannot be
    started, instead of accepting webhooks that would never be sent.
  - A request with more than 200 headers, or a header block larger than
    cpp-httplib ever accepted, is answered 431 where the C++ server answered 400.
  - A request body is at most 1 MiB (413; cpp-httplib allowed 100 MiB) and must
    arrive within 30 seconds (408), and the API serves as many connections at
    once as it has worker threads, as httplib's pool did; the rest wait.
  - A password being chosen (at sign-in with `new_password`, for a new user, or
    as a change, one's own or another user's) must have at least 15
    characters, must not be `look_at_me` and must not be the password it
    replaces, or it is refused with 400; the C++ server took any password of 1
    to 256 bytes. Existing passwords still sign in, and the dashboard says what
    a new password needs
    ([ADR-0016](docs/adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)).
  - The login throttle counts an IPv6 client by its /64 network, since one host
    can use any address in it; the audit log still names the full address.
  - Retention days and the group ids of a new user or of an agent's groups must
    be whole numbers: a fraction is 400, and a value beyond 32 bits is out of
    range, where nlohmann's conversion turned `4294967297` days into 1.
  - Each connection to the enrollment port may have 4 messages waiting instead
    of libzmq's default of 1000, so a host that reaches the port cannot queue
    about 64 MB; libzmq stops reading such a connection and loses nothing.
  - A config file that is not valid UTF-8 is refused with an error naming the
    file, by the server and the agent, rather than read with the byte replaced,
    which could have pointed `DB_PATH` at a new, empty database.
  - A malformed JSON body gets nlohmann/json's error message word for word,
    and a NUL byte after a document ends it, as in the C++ server; a document
    nested 128 levels deep or more is refused (nlohmann had no limit), so no
    request can overflow a server thread's stack.
  - A command-line argument that is not valid Unicode is refused with an error
    by the server and the agent, rather than changed into a different path; the
    C++ programs took its bytes as they were. `--help` and `--version` still
    act when such an argument comes after them.
  - A log file that cannot be opened is reported on the console at startup;
    the C++ server carried on silently.
  - Every log entry is one line: control characters in a message are escaped
    (`\n`, `\u{1b}`) and usernames, silence indicators and request paths are
    quoted, so text a client chose cannot forge an entry such as an `AUDIT`
    line. The agent's log does the same.
- The Rust code is laid out like the C++ code: the agent in `agent-rs/`, the
  server in `server-rs/`, and what both use in `common-rs/`: the `thewatcher`
  library, the new `thewatcher-host` crate (signals, Windows service, service
  definitions, ZeroMQ settings) and the patched `zmq-sys`. `agent-rs/` is now
  the agent crate itself; its library and `vendor/` moved to `common-rs/`. All
  are one Cargo workspace whose `Cargo.toml` and `Cargo.lock` are at the
  repository root, so Cargo runs from there and builds into `target/`.
- CI: the Rust jobs are `rust-linux` (with a PostgreSQL 16 service; the
  PostgreSQL tests fail there instead of skipping), `rust-windows` and
  `rust-msrv`; both platform jobs run the Rust agent against the Rust server
  and check the server's `--version` and `--init-config`. `cpp-agent-e2e` runs
  the Meson-built C++ agent against the Rust server. The Meson jobs build and
  test only the C++ agent. `rust-dependencies` runs cargo-deny (`deny.toml`) on
  every change and weekly, failing on a RustSec advisory, a yanked crate, a
  licence outside the allowlist or a source other than crates.io, and
  Dependabot proposes Cargo and GitHub Action updates weekly. Every third-party
  action in every workflow is pinned to a commit, and Meson and Ninja to a
  version. A pull request that changes what the packages are built from runs
  the release build. The Windows installer job checks that a first install
  leaves the first admin password in a file only SYSTEM, Administrators and its
  owner can open, and that an upgrade and an uninstall keep it.
- The PostgreSQL tests have no default local database: they run when
  `THEWATCHER_POSTGRES_TEST_DSN` is set and skip otherwise (docs/development.md).

### Removed

- The server on FreeBSD. The Rust server supports Linux and Windows only, so
  the FreeBSD release packages only the C++ agent;
  `packaging/freebsd/thewatcher_server` and the server parts of the FreeBSD
  package scripts are gone.
- The C++ server: `server/`, `server_tests/`, `integration_tests/`, the
  server-only test helpers, its Meson targets and the `postgres` Meson option,
  the `sqlite3` and `cpp-httplib` subprojects, and `common/text_safety.hpp`
  (now `common-rs/thewatcher/src/text_safety.rs`). The C++ agent stays, built and
  tested with Meson on Linux, Windows and FreeBSD.
- `scripts/setup-build-env-bsd.sh --skip-postgres` and the PostgreSQL client it
  installed: the BSDs build only the C++ agent.

## [0.11.1] - 2026-12-08

### Fixed

- The C++ agent's outbox (`agent/outbox.hpp`) no longer has undefined
  behaviour when a frame class has a limit of 0. Queuing a frame in such a
  class called `pop_front` on an empty queue; now the frame is dropped and
  counted, as the Rust agent's outbox does. The agent's limits (64 urgent,
  32 bulk) never hit this.

### Removed

- `agent/enrollment_client.cpp`: a declaration of an `EnrollmentClient` class
  that was never defined, built or used. The agent enrolls through
  `agent/enrollment.cpp`.

## [0.11.0] - 2026-12-08

### Added

- A Rust implementation of the agent in `agent-rs/` (docs/rust-agent.md), a
  drop-in replacement for the C++ agent on Linux and Windows: the same
  `TheWatcherAgent` binary name, `TheWatcherAgent.conf` keys, command-line
  options, exit codes, Windows service and wire protocol. It covers enrollment
  with SEC-08 server-key pinning, the CURVE data plane with the SEC-02 socket
  limits and keepalives, heartbeats, config requests and updates, every
  operator command, the bounded outbox, all six collectors (CPU, memory, disk,
  process, network, log), `--init-config` and the Windows service. It is a
  Cargo workspace: the `thewatcher` library (no networking) and the
  `thewatcher-agent` binary crate. Its tests port the C++ agent's scenarios
  (GIVEN/WHEN/THEN), and an end-to-end test runs it against the Meson-built
  server. The C++ agent is kept, and is still built and tested everywhere, so
  FreeBSD and other Unix systems keep an agent ([ADR-0008](docs/adr/0008-linux-and-windows-packages-ship-the-rust-agent.md)).
- `agent-rs/vendor/zmq-sys`: the `zmq-sys` crate patched to build libzmq 4.3.5
  with libsodium, so the Rust agent's libzmq has CURVE. Both are compiled in
  statically ([ADR-0009](docs/adr/0009-the-rust-agent-builds-libzmq-with-libsodium.md)).
- CI jobs for the Rust agent (`agent-rs/`): `cargo fmt --check`, `cargo clippy
  -D warnings` and `cargo test` on Ubuntu 24.04 and Windows with the stable
  toolchain, and a `cargo check` with the workspace's declared `rust-version`.
- `scripts/check_raii_locks.py` skips directories tagged with a
  `CACHEDIR.TAG`, such as Cargo's `agent-rs/target/`. libzmq's C++ sources,
  unpacked there by the Rust build, otherwise failed a local run.
- CI job `rust-agent-e2e`: the Rust agent's end-to-end test
  (`agent-rs/agent/tests/e2e_server.rs`) against the server binary the `linux`
  job builds with Meson.
- `scripts/check_version_consistency.py` also checks the Rust workspace version
  (`agent-rs/Cargo.toml` and the `thewatcher` and `thewatcher-agent` entries of
  `agent-rs/Cargo.lock`). Its own tests, `scripts/check_version_consistency_test.py`,
  are the `version_consistency_checker` Meson test and run in CI.

### Changed

- The Linux agent packages and the Windows agent installer now ship the Rust
  agent. The release builds it with one pinned toolchain (`RUST_VERSION` in
  `.github/workflows/release.yml`): inside each distro container after the
  Meson build and tests, and on Windows in the MSVC environment after
  `meson-build.cmd`. On Alpine it links dynamically against the distro's
  `libstdc++`. FreeBSD packages and source builds keep the C++ agent, which is
  still built and tested everywhere. The Linux builds install the toolchain
  with `scripts/release/install-rustup.sh`, which runs a pinned rustup only
  after its `rustup-init` matches a sha256 kept in the script.
- `scripts/setup-build-env-linux.sh` installs `findutils` on openSUSE and the
  RHEL family, and fails when `find` is missing. The openSUSE image has no
  `find`, so libtool built a `libsodium.a` without its CPU-specific code, and
  the Rust agent failed to link there.
- Behaviour that differs in the Rust agent (docs/rust-agent.md):
  - Log monitor patterns are matched with the linear-time Rust `regex` crate,
    so a pattern cannot backtrack exponentially. The whole line, up to 64 KiB,
    is searched, where the C++ agent searches its first 4 KiB. Some ECMAScript
    syntax is read differently (look-ahead is refused, `[` inside a class
    opens a nested class, `\<` and `\>` are word boundaries). A pattern the
    agent cannot compile is skipped with a warning, as before.
  - `Ctrl+C` and `SIGTERM` stop the agent on Linux. The C++ agent blocks both
    in every thread but one, and its console `Ctrl+C` did nothing on Linux.
    Every ZeroMQ call is retried on `EINTR` instead.
  - A process whose `/proc/<pid>/stat` cannot be parsed is skipped, not
    reported with zeros. A process table that cannot be read is logged as an
    error.
  - On Linux, a log path with a `..` after a directory that does not exist
    is refused rather than normalised. On Windows both agents resolve `..`
    by name, as Windows does when opening a path.
  - A log file whose real location the OS cannot report after it is opened
    (Linux without `/proc`) is not read. The C++ agent reads it after
    checking only the path it opened, as it always does on FreeBSD, where it
    has no way to ask.
  - An error from one collector is logged and the rest of the snapshot is
    still sent; the C++ agent drops the whole pass. A worker thread that
    panics, or an IO thread that can no longer poll its sockets, makes the
    agent exit with status 1 (a service-specific error under the Windows
    service manager), so it is restarted.
  - A server message that is not exactly an empty delimiter and a payload is
    dropped whole, never read as the start of the next message.
  - When `TheWatcherAgent.conf` has only one of `AGENT_PUBLIC_KEY` and
    `AGENT_SECRET_KEY`, the other is filled in so the two are one pair: the
    public key is derived from the secret key, and a public key without its
    secret is replaced with a whole new pair. The C++ agent fills the missing
    one from an unrelated new pair, which the server's handshake rejects. A
    secret key that is not a CURVE key then stops the agent with an error.
  - A process's CPU percent is only computed against an earlier sample of the
    same process: a new process that reuses an exited one's pid (told apart by
    its start time) reports 0 on its first update, like any new process. The
    C++ agent compares the two processes.

### Fixed

- The dashboard test for a bookmarked view that no longer exists (#165) waits
  for the `#view-N` hash to be cleared. The hash is cleared in an effect that
  can run after the agents appear, so the test failed now and then in CI.

## [0.10.3] - 2026-12-01

### Added

- An architecture decision record (ADR) register in `docs/adr/`
  ([index](docs/adr/index.md)): a template, the rules for when a record is
  written, and records of the decisions made in this release (the service setup,
  the secure first-install defaults, the agent restart policy, the unconfigured
  agent, the installer compiler and when a FreeBSD package stops its service).
  `scripts/check_adr.py`
  (`meson test adr_register`) fails when a record lacks its status, date or
  sections, when the numbering has a gap, or when the index and the records
  disagree; `scripts/check_adr_test.py` (`meson test adr_checker`) tests the
  checker itself. The index is parsed by splitting rows on `|`, not with one
  regular expression over the whole row, whose backtracking grew quadratically
  with the length of a row (SonarCloud `python:S8786`). A row that links a record
  but does not have its four columns is reported, not skipped, so a stale extra
  row beside the correct one cannot pass.
- Installing a package or installer now sets the service up, with no manual
  steps (docs/installation.md, docs/releases.md):
  - **Linux packages** (deb, rpm, Arch, Alpine) create the service user
    (`thewatcher`, `thewatcher-agent`), a private config directory, the config
    and, for the server, the data directory; install a systemd unit (OpenRC
    script on Alpine); enable the service and start it when an init system is
    running; and open TCP 5555 and 5556 in a running `ufw` or `firewalld` (server
    first install only). Upgrades restart a running service, never change the
    config, never enable a service the administrator disabled and never add a
    removed firewall rule back. An install that stops part way leaves a marker
    (`/var/lib/thewatcher-setup/<server|agent>.incomplete`, a directory only root
    can write, because the service user owns its config directory and could aim a
    symlink there at a file root would truncate), so the package manager's retry
    (an upgrade) finishes it. Removal stops and disables the service, takes back
    the ufw or firewalld rules the server install added, and keeps the config, data
    and user. An install retried after a run that left the service group behind
    uses that group instead of failing at the same step.
  - **FreeBSD packages** install an rc.d script and create the user and config;
    `pkg` post-install sets `thewatcher_server_enable` / `thewatcher_agent_enable`
    in `rc.conf` when they were never set. They do not start the service: `pkg`
    ends every process a package script leaves running, so a service started
    there was dead before the install finished. Start it with
    `service thewatcher_server start` afterwards (for a configured agent,
    `service thewatcher_agent start`), or `onestart` instead of `start` when
    `rc.conf` has the service set to `NO` or empty (rc.subr refuses a plain
    `start` for a service that is not enabled). The `rc.conf` value is the
    administrator's choice: `NO` is kept, and so is an empty value.
    When `rc.conf` cannot be written (an image build, a restricted jail) the
    helper says so and how to enable the service by hand, instead of reporting it
    enabled and then disabled. A package stops its service only when it is removed,
    from `post-deinstall` (pkg runs the old `pre-deinstall` during an upgrade, and
    `post-install` cannot start the service again), so an upgrade leaves a running
    service running and says how to restart it. The rc.d scripts start `daemon`
    with `-f`, so `service ... start` over ssh returns instead of waiting for the
    service to exit (this made the FreeBSD release job run until its timeout), and
    send what the service prints to stderr to syslog.
  - **Windows installers** create the config, register the service with
    restart-on-failure recovery actions and start it on a first install. The
    server installer adds an inbound firewall rule for TCP 5555 and 5556 on the
    Domain and Private profiles for the server program (first install only; the
    uninstaller removes it). The agent installer has a wizard page for the server
    address and enrollment token, and `/SERVER=` plus the `ENROLLMENT_TOKEN`
    environment variable for silent installs (not a switch: Setup's `/LOG=`
    writes its whole command line to the log). An upgrade keeps the existing agent
    config, and says so when `/SERVER=` was given and not applied. When setup stops
    before the service is registered, the advice shown creates the config first.
    A replacement of the registration that stops half way (the old service is
    still marked for deletion) leaves a `<service>.replacing` marker in
    `C:\ProgramData\TheWatcher`, so the run that finishes it is still an upgrade: a
    firewall rule you narrowed stays, and a service you had stopped stays stopped.
  - The agent needs the server address: Linux and FreeBSD packages read
    `THEWATCHER_SERVER` and `ENROLLMENT_TOKEN` from the environment or use an
    existing config. Without an address the agent service is enabled but not
    started (a manual start type on Windows), and the install says how to finish.
    `/usr/lib/thewatcher/service-setup-agent agent install` (FreeBSD:
    `/usr/local/libexec/thewatcher/service-setup-agent agent setup`) can be run
    again at any time to finish it. Each package installs its own copy of the
    helper, because the server and the agent are installed side by side and
    `dpkg`, `pacman`, `apk` and `pkg` refuse a file two packages own.
- `TheWatcherServer --init-config` and `TheWatcherAgent --init-config` create
  the config file when it does not exist and exit. An existing config is never
  changed, so the command is safe to run on every package upgrade. The server
  config it creates has a generated CURVE key pair, `API_HOST=127.0.0.1` and a
  random `ENROLLMENT_TOKEN`; `--db-path` keeps the database outside the config
  directory. The agent requires `--server-host` and takes `--enrollment-token`.
  Nothing is written when a value is refused. See docs/configuration.md.
- `common/crypto.hpp` `generate_hex_token()` returns random bytes from libsodium
  as lowercase hex, used for the enrollment token.
- Tests: `scripts/check_init_config.py` (`cli_init_config`) runs the built
  binaries; `scripts/release/service_setup_test.py` and
  `scripts/release/freebsd_setup_test.py` run the setup helpers against a fake
  root with stand-in commands; `release_tool_test.py` covers the package
  scripts and the nfpm and pkg manifests. CI installs the packages in clean
  distro containers (`smoke-service.sh`), in the FreeBSD VM (`freebsd-smoke.sh`)
  and on the Windows runner, and runs the services.

### Changed

- The Windows installers are built with **Inno Setup 7** (7.1.1), up from 6. The
  release workflow installs it with `scripts/release/install-inno-setup.ps1`, which
  downloads the pinned version from the vendor's GitHub release and refuses to run
  it unless its SHA-256 and Authenticode signature match, because the runner
  image only ships 6.7.1 and an unpinned compiler could change between runs. The
  installer script compiles unchanged with both versions
  ([ADR-0006](docs/adr/0006-build-the-windows-installers-with-inno-setup-7.md)).
- The Linux package metadata depends on the package that provides `useradd`
  (`passwd`, `shadow-utils`, `shadow`) and, on Alpine, on `openrc`.
- `release_tool.py nfpm-config` needs `--packaging-dir` and `--scripts-dir`, and
  the new `package-scripts` command writes the maintainer scripts the package
  runs; the FreeBSD manifest carries `post-install` and `post-deinstall` scripts.
- `.gitattributes` keeps LF line endings for the packaged service files.

### Fixed

- The Python tooling and its tests (`release_tool.py`, `service_setup_test.py`,
  `freebsd_setup_test.py`, `release_tool_test.py`, `check_adr_test.py`) no longer
  pass `newline=` to `Path.write_text`, which needs Python 3.10: Rocky 9 has 3.9,
  so four test files failed there. They write bytes instead, and a test rejects
  `newline=` on `write_text` and `read_text` anywhere under `scripts/`.
- FreeBSD: the setup no longer starts the service from the `pkg` script (see
  above), the smoke test starts it as an administrator would, and the helper
  reads the service-scoped `rc.conf` value (`sysrc -s`), keeps an empty
  `*_enable` value, and tells an agent's operator to add `ENROLLMENT_TOKEN` when
  the server has one.
- Linux and FreeBSD: the config is checked and its mode set while root owns its
  directory, and a config that is a symbolic link is left alone with a warning,
  so a compromised service cannot aim a root `chmod` at another file.
- Linux: firewall changes no longer reload firewalld (which dropped runtime-only
  rules), use the default zone and remember it, are written in both the running
  and the permanent configuration, and removal deletes only what the install
  recorded, in the recorded zone. Debian maintainer scripts start and restart the
  service through `deb-systemd-invoke`, which honours `policy-rc.d`, and
  `prerm deconfigure` no longer stops the service, which `postinst
  abort-deconfigure` could not undo.
- Linux and FreeBSD: root takes the config directory before its mode is set (the
  other way round, the service user could make it writable in the gap). Linux
  firewalld: a permanent rule that is not loaded is opened in the running firewall
  too, and a removal that fails while the port is still open is reported and keeps
  the record, while one that fails because the port is gone is not an error.
- Linux: a firewall rule that could not be added at install is remembered in a file
  of its own (`<component>.firewall-pending`, one `<port> <scope>` line per failed port,
  scope `both`, `permanent` or `running`) and retried by the next upgrade for exactly
  that port and configuration (a permanent rule an administrator removed since is not
  added back, and the port is not opened because only the running add had failed), which changes nothing else about the
  service, so a service the administrator stopped or disabled stays that way and a
  rule they removed for a port that did open is not added back. An upgrade that finds
  no firewall running keeps the list. The install only says a port is open from anywhere when
  this run opened it. `ufw` outbound and routed rules (`ALLOW OUT`, `ALLOW FWD`) no
  longer count as the inbound rule. A firewalld query that fails is "unknown", not
  "absent": nothing is added for that port, which stays on the pending list and is
  added, recorded and later removable once the query works, and a retry after a
  permanent add that worked and a running add that failed now owns the running rule
  too.
- Linux: a retry works only on the firewall that failed (`ufw` lines are `<port> ufw`),
  so a ufw rule the administrator deleted is not added back because firewalld failed;
  with firewalld down at removal, a running-only record is dropped (that rule is gone
  with firewalld) and no permanent removal is advised for it, and only the permanent
  rule stays recorded for the rest.
- Linux firewall retry state: each pending entry (`<port> <scope> [<zone>]`) is
  cleared only by its own firewall, so a `ufw` entry waits while only firewalld runs;
  the zone an attempt started in is stored and used by the retry; a failed
  default-zone lookup keeps the original scope; a running retry waits when the owned
  permanent rule cannot be queried; and a permanent retry whose running rule is gone
  waits too (a firewalld reload drops running rules as well as a removal does), with a
  warning, instead of opening the port or cancelling the retry.
  Once the running rule is confirmed absent the install stops owning it (the record is
  trimmed) and the pending entry carries a `runtime-gone` flag instead, so a rule the
  administrator adds later is never removed with the package.
- Windows: a first install whose setup stopped after the service was registered
  still owes the firewall rule; the recovery advice starts the service only once its
  config exists and then removes the `.pending` reminder; the kept-config note names
  `SERVER_ADDRESS` and `ENROLLMENT_ADDRESS` as well as `THEWATCHER_SERVER`; and the
  agent address and token are only checked when a config is being created, so an
  upgrade is not stopped by an environment variable it does not use.
- FreeBSD: the rc scripts check the configured config path in `start_precmd` and pass it
  as one quoted argument, so a path with a space works (rc.subr splits `required_files`
  and the evaluated command line on spaces). The path is also escaped for the evaluation (a dollar sign,
  backtick, quote or backslash in it stays literal). The package removal hook stops a service
  only when the pid file's process is a `daemon(8)` whose retitled process name
  (`daemon: /usr/local/bin/TheWatcher<Component>[<pid>] (daemon)`) names that component's
  binary (another service's supervisor is left alone; the `-P` argument is not in what
  `ps` shows for a supervisor), and says how to stop it when
  it is still running after 30 seconds. The install notes give `onerestart` for a service
  started with `onestart`. Linux firewall retries remember which firewall ran during the
  run (one that starts or stops in between neither drops nor restores entries), and the
  firewalld message names each port's zone. The Windows installer stops a replacement
  before anything is removed if the replacement marker cannot be written, and a setup that
  fails after recording a start restarts the services and clears those records.
  A service that was running is recorded as owed a start (its `.pending` file) before the old
  registration is removed, not only when its start fails, so a setup cut off in between does
  not leave it mistaken for one the administrator stopped; a cancelled install clears it
  once the service is positively reported RUNNING again (and keeps it if the restart failed
  or the state cannot be told).
- The nfpm and wrap downloads retry six times with curl's doubling wait (about a minute)
  instead of five times 2 seconds apart, which a GitHub release download answering HTTP 500 for
  longer than ten seconds failed the whole fedora-43 release job.
- The smoke tests give the agent 20 seconds and the server 50, and the FreeBSD one
  starts and checks the agent after the reinstall too.
- Linux firewall removal rewrites the record so it names only what could not be
  taken back (a port, and only the configuration that failed or whose state is
  unknown), instead of keeping every entry after a partial failure.
- Linux firewalld: the running and the permanent rule are recorded separately
  (`firewalld`, `firewalld-permanent`, `firewalld-runtime`), so removal takes back
  only what the install added, and a removal whose result cannot be told because
  firewalld stopped answering is reported and keeps the record.
- Linux firewalld: a port that was open only in the running firewall before the
  install is not closed again on removal (only the permanent rule the install added
  is recorded and removed). The Linux and Windows guides say that an agent
  installed without a server address has no config and is not started.
- Windows installers: a firewall rule or a start that failed after the service was
  registered is remembered in a `*.pending` file in the config directory and
  finished by the next run, the recovery message no longer advises registering a
  service that exists, and an enrollment token with a character outside ASCII is
  refused, because the agent's command line would change it.
- `server --init-config` refuses a database path that starts or ends with
  whitespace (the loader would trim it and open another file); the smoke test
  compares the saved host and token literally and gives the server 40 seconds;
  the helper path check uses `fullmatch`; tests read fixtures as bytes and check
  that an install finished before checking its cleanup. The FreeBSD agent hint
  uses `service <name> onestart` (rc.subr refuses a plain start while the service
  is not enabled), the Windows kept-config note says to delete the pinned server
  key lines when changing the server, and the OpenRC agent message says the
  config is missing or not readable.
- `scripts/release/freebsd-smoke.sh` prints the process list, service status,
  directory modes, service logs and a five-second foreground run of the server
  when a check fails, so a service that is "not running" on the FreeBSD runner
  can be told apart from a server that crashes at start.

### Known limits

- The agent is restarted after a failure by systemd and by the Windows service
  recovery actions. Alpine (OpenRC) and FreeBSD do not supervise it at all: a
  supervisor that restarts it however it exits would also restart it after a
  `DISCONNECT` command, which ends it on purpose (issue #85), so a crashed agent
  stays down there.
- On Debian and Ubuntu, installing a package again after `apt remove` counts as
  an upgrade (dpkg remembers the removed version), so the service stays disabled:
  run `systemctl enable --now thewatcher-server.service` (or
  `thewatcher-agent.service` for the agent package). RPM, Arch and Alpine
  packages and FreeBSD set the service up again by themselves, as a new install.

## [0.10.2] - 2026-12-01

### Added

- Documentation: `docs/linux-installation.md` and `docs/windows-installation.md`
  walk through installing and configuring the server and the agent from the
  prebuilt packages: service users and directories, generating and editing the
  config, systemd units (Linux), Windows services and failure recovery,
  firewall rules, enrollment, upgrades, backups and troubleshooting.
- Documentation: `docs/reverse-proxy.md` lists what a reverse proxy must do for
  the dashboard (HTTPS, the original `Host`, `X-Forwarded-Proto`, `X-Real-IP`
  with `TRUSTED_PROXIES`) and gives complete nginx, Apache httpd, Caddy and IIS
  configurations, a verification checklist and troubleshooting.

### Changed

- Documentation: the port-80 nginx and Apache dashboard examples in
  `docs/installation.md` are replaced by a pointer to `docs/reverse-proxy.md`.
  They could not keep a sign-in on a real host name, because the session cookie
  is `Secure` and they did not use HTTPS. The Vite development-only proxies
  stay, with that caveat.

## [0.10.1] - 2026-11-30

### Fixed

- `scripts/setup-build-env-linux.sh` failed on Rocky, Alma and CentOS Stream
  with `No match for argument: ninja-build`: those distros keep it in the
  CodeReady Builder repository (`crb` on 9, `powertools` on 8), which is
  disabled by default. The script now enables that repository first. It still
  warns on RHEL, where the repository comes from `subscription-manager`.
- The same script failed on Rocky, Alma and CentOS Stream container images with
  `package curl-minimal conflicts with curl`: those images ship `curl-minimal`,
  so asking `dnf` for `curl` cannot succeed. It now requests `curl` only when no
  `curl` is installed.
- `packaging/windows/TheWatcher.iss` did not compile with Inno Setup
  (`Unknown preprocessor directive`): a continuation line that started with the
  Pascal character literal `#13#10` was read by the preprocessor as a directive.
  Nothing compiled the installer in CI, so it went unnoticed. The line is
  reworked, a test rejects any line that starts with an unknown `#` directive,
  and the release workflow compiles both installers in a one-minute check
  before it starts the Windows build.
- Release downloads (nfpm, wrap archives) retry on every error, including
  GitHub's non-standard `618 jwt:expired` answer that `curl --retry` ignores.

### Changed

- **Behaviour change (Windows):** the single installer that installed the server
  and the agent together is now two installers, one for each, built from
  `packaging/windows/TheWatcher.iss` with `THEWATCHER_COMPONENT=server` or
  `agent` (the script refuses to compile without it). Each has its own
  identity, so they install, upgrade and uninstall independently, and each
  stops, registers and restarts only its own service. Server and agent are
  separate packages on every platform. **Upgrade note:** neither installer
  reuses the old combined installer's identity (Setup would append to its
  uninstall log and a later server uninstall could replay the old agent
  removal), and both refuse to run while that installation is present. Uninstall
  it first, which removes both services and keeps the configuration, then
  install the ones you need and start their services: a fresh install starts
  nothing.

### Added

- A rolling `latest` release. Every push to `main` runs
  `.github/workflows/release.yml`, which builds and tests the server and agent
  and publishes them to the `latest` GitHub pre-release: native packages for
  Debian 12, Ubuntu 22.04 and 24.04 (`.deb`), Fedora 43, Rocky Linux 9 and
  openSUSE Tumbleweed (`.rpm`), Alpine 3.22 (`.apk`) and Arch Linux
  (`.pkg.tar.zst`) on `x86_64` and `aarch64` (Arch: `x86_64` only); FreeBSD 14
  `.pkg` files; and Windows installers. Every platform has exactly two
  packages, a server package and an agent package, both attached to the
  release. The server packages include the dashboard bundle. Each Linux package is installed in a
  clean container of its own distro before it is published, and the release
  carries a `SHA256SUMS` file. Pull requests that change the release machinery
  run the same build without publishing. See `docs/releases.md`.
- `packaging/linux/distros.json` lists the Linux distros, their package
  formats and their runtime dependencies. `scripts/release/release_tool.py`
  turns it into the build matrix and the package configurations, and has
  tests (`meson test --suite release`) that also check the workflow keeps a
  read-only token outside its publish job.
- The release workflow is hardened as SonarCloud requires: third-party actions
  are pinned to commit SHAs, the dashboard is installed with
  `npm ci --ignore-scripts`, and downloads accept HTTPS only (including
  redirects). Tests fail if any of these regress.
- The Windows binaries use the shared Visual C++ runtime, which a clean machine
  lacks. Both Windows installers now ship the runtime DLLs next to the
  executable (`TheWatcher.iss` installs them when the release workflow has
  staged them).
- **Linux releases include PostgreSQL support.** The release build fails if the
  Linux server binary does not link `libpq`, and the server packages depend on
  it. The Windows and FreeBSD servers remain SQLite-only.

### Known limits

- The packages are unsigned and ship no service units (systemd, OpenRC, rc.d);
  see `docs/releases.md`.

## [0.10.0] - 2026-11-30

### Security

- Deleting an agent and approving the same id again with a new key no longer
  revives the old key's live session. ZAP now reports `<agent_id>:<key>` as
  the session identity and the server compares the key with the agent's
  record on every frame (#144).

- A deleted agent that is approved again with the same key no longer revives
  the old session: ZAP now reports `<agent_id>:<generation>:<key>`, where the
  generation changes with every fresh approval of a key, and the server checks
  it on every frame. The key goes last, so a Z85 key containing `:` parses
  correctly. Frames whose `agent_id` does not have the enrollment format are
  dropped, also when CURVE is disabled (#183).

- The server sanitises every agent-supplied string (log-match indicator,
  severity and path, hostnames, mount points, interface and process names)
  before logging it, through one function, so an agent can no longer forge
  log lines (#157).

- Every route that parses a JSON body now answers `415` for a non-JSON
  `Content-Type` (acknowledge and bulk acknowledge did not). Integer fields
  (`interval_seconds`, `limit`, collector intervals, settings, `until_ms`,
  `start_ms`, `end_ms`) reject `2.5`, strings and booleans with 400 instead of
  truncating them, so `until_ms: 0.5` can no longer start indefinite
  maintenance. Command `args` must be an array of at most 4096 integers from 0
  to 255, checked before conversion.

- Deleting an agent reads view agent lists as decoded strings: an escaped id is
  found, `node-ab` no longer blocks `node-a`, a malformed list that contains the
  id aborts the delete, and text that is not JSON is refused when it mentions
  the id or could hide it behind an escape. The agent's ZAP key is removed only
  after the delete commits.

- A login whose session cannot be stored is a logged generic 500, not a 400
  carrying the database error.

- Creating a missing config-directory level no longer follows a link: it is
  opened with `O_NOFOLLOW` and only a directory the server just created is
  chmodded (a link or non-directory at that level is refused; on Windows a
  junction is refused). Before, `chmod` followed a link that appeared after the
  existence check.

- `command_type` of `POST /api/agents/:id/command` must be an integer from 0 to
  255; before, 262 wrapped to a valid type and 6.5 was accepted as 6.

- The config-directory check now runs on the deepest existing level before
  any missing level is created, so a symlink planted by another user (for
  example `/tmp/link/new/...`) no longer makes the server create directories
  inside the link target before refusing.

- A config path that goes through a symbolic link or junction is now judged
  where the link lives: the path is walked as given, and each link needs a
  directory that passes the ancestor check and its own owner/ACL (POSIX: a
  link in a sticky directory must be owned by root or the current user;
  Windows: the link's owner and DACL are read without following it). Before,
  only the resolved target chain was checked, so another user who owned
  `/tmp/link` could retarget it after the check.

- Command routes (`/command`, `/set_interval`, `/set_process_limit`) validate
  the body before checking whether the agent is online, so an invalid body is
  `400` for an offline agent instead of `409`.

- The config-directory check now covers every existing ancestor up to the
  filesystem root, not only the directory itself: another user who can write
  to an ancestor (for example `/shared` for `/shared/thewatcher/...`) could
  rename or replace the checked directory between the check and the open.
  POSIX: an ancestor must be owned by root or the current user and must not be
  group/other writable unless it has the sticky bit (like `/tmp`). Windows: the
  owner must be SYSTEM, Administrators, TrustedInstaller or the current user,
  and no other account may hold `DELETE`, `FILE_DELETE_CHILD`, `WRITE_DAC`,
  `WRITE_OWNER` or `GENERIC_ALL` on it (inherit-only entries and the add-file
  right Users have on `C:\ProgramData` are ignored). Default locations still
  pass.

- The Windows ACL check no longer skips entries it cannot read: an
  object-specific allow entry (or any type other than allow/deny) now makes the
  directory unsafe, and the error names the entry type. Deny entries are
  skipped.

- `--uninstall-service` is handled before the config directory is validated, so
  a machine with a loose or missing config directory can still remove the
  service. `--install-service` and a normal start keep the check.

- **Behaviour change:** the server refuses to start when the directory that
  holds its config can be changed by other local users (Windows: an owner other
  than SYSTEM, Administrators or the current user, or a write-type allow entry
  for any other account such as Users; POSIX: not owned by root or the current
  user, or group/other writable). A missing directory is created private. Before,
  a standard user could pre-create `C:\ProgramData\TheWatcher` and plant a
  `TheWatcherServer.conf` the server then trusted. Hand-made installs with loose
  permissions must fix them (the installer already does) or pass `--config` with
  a private path; see `docs/configuration.md` (#58).

- A group admin's scope over a user (role change, disable, enable, delete,
  membership edit) is now checked inside the store's write transaction instead
  of by a separate read in the API, so a user moved out of the admin's groups
  during the request cannot be changed and concurrent memberships are not
  overwritten (#64). The PostgreSQL user-admin transaction now rolls back when
  `COMMIT` fails instead of leaving the shared connection in an aborted
  transaction.

- The last enabled global admin can no longer be disabled, deleted or demoted;
  the API answers 409. The check is part of the store write (one statement on
  SQLite, an advisory-locked transaction on PostgreSQL), so concurrent requests
  cannot both pass it (#64).

- A global operator's `PUT /api/settings` is no longer a way to test guesses at a
  webhook URL: any webhook value other than the masked form is a 403 without
  being compared to the stored URL.

- **Behaviour change:** `DELETE /api/agents/:id` is admins only: a global admin
  for any agent, a group admin for agents of their own groups. Global and group
  operators get 403 (it was open to every operator) and the dashboard no longer
  shows them Delete. Since reject now applies to pending agents only, deleting
  is how an approved agent is revoked, and a global operator can no longer do
  that.

- **Behaviour change:** webhook URLs in `/api/settings` are admin-only. A global
  operator gets them masked (`https://host/…`, with `webhooks_masked: true`) and
  a `PUT` that changes either URL is a 403 with nothing written; the masked
  value sent back is ignored for every role. The Settings page shows them
  read-only to operators.

- `PUT /api/users/:id/password` checks permission before looking the user up:
  a non-admin gets 403 for any id but their own, so user ids can no longer be
  probed. A global admin gets 404 (was 400) for an unknown id.

- Views no longer reveal agent ids from other groups: group-scoped users
  only receive the agent ids they can access, in the list, in a single view
  and in create/update replies (#163).

- Agent approval is validated first and written in one transaction. It must
  name its groups (`group_ids`, `[]` for none); the old fallback to a group
  literally named "Admins" is gone. Unknown agent is 404, an agent that is not
  pending is 409, a bad or unknown group is 400, and in each case nothing is
  changed (#63).

- `make_store` no longer writes the PostgreSQL DSN, password included, to the
  debug log: the logged target goes through `redact_dsn`, which now also
  handles quoted passwords (`password='a b'`), spaces around `=` and
  `postgresql://user:pw@host/db` URIs, including a `password=` query
  parameter (#81, part of #12).

### Fixed

- A reconnecting agent is no longer shut out by its own dead connection:
  the ROUTER and the agent DEALER use ZMTP heartbeats and TCP keepalive, and
  the ROUTER uses `ZMQ_ROUTER_HANDOVER` (#143).

- **Behaviour change:** an approved agent that enrolls again with a different
  key is now refused with a "public key mismatch" reply instead of being told
  it is approved and then never connecting. Rotate a key by deleting the
  agent and approving the new enrollment (#155, documented in
  `docs/threat-model.md`).

- Invalid UTF-8 in agent-reported strings is replaced with U+FFFD when
  metrics, log matches and enrollment requests arrive, so alerts, reports
  and storage never see it. A failing scheduled report no longer ends the
  server loop (rest of #56).

- Docs: the local sanitizer command in `docs/build-environment.md` now
  excludes the `timing` suite like CI's blocking step, and the informational
  `--suite timing` command is listed separately.

- Tests: test servers no longer take their ports from a probe-and-release
  helper. That picked a port, freed it and let the server bind it later, so
  two draws in one process could match, test processes could pick the same
  port, and on FreeBSD (default ephemeral range from 10000) an outgoing
  connection could take it; the server then failed with "Failed to listen"
  (seen on FreeBSD CI in `server_enrollment_security`). `ServerFixture`,
  `ServerRunner` and the API tests now bind OS-assigned ports
  (`tcp://127.0.0.1:*`, API port 0) that the server holds from the bind on, and
  read the actual ones back. `Server` gained `router_endpoint()`,
  `enrollment_endpoint()` and `api_port()`, `ApiServer` gained `port()` and
  accepts port 0, and the server logs the endpoints it actually bound. The
  config file loader is unchanged. `free_zmq_endpoint()` / `free_http_port()`
  remain for code that still calls them, but now take an OS-assigned port
  instead of walking the fixed 20000-32767 range (which overlaps the FreeBSD
  and OpenBSD ephemeral ranges), and remember what they handed out so a
  process never gets the same port twice. Nothing in the tree calls them
  besides the `net_helpers` test.

- The dashboard pages alerts with a keyset cursor (`before_created_at`,
  `before_alert_id`) instead of `offset`, so alerts that arrive, are
  acknowledged or are archived between requests no longer repeat or skip rows.
  `GET /api/alerts` and `/api/alerts/unacknowledged` accept the cursor (both
  values or neither; not with `offset`); `offset` still works for other clients.

- Bulk acknowledge and archive from the dashboard send ids in batches of 1000,
  so "Select all" on more than 1000 alerts no longer fails with 400. A failing
  batch stops the rest; earlier batches stay applied.

- `SqliteStore::create_group_if_absent` is one `INSERT ... ON CONFLICT DO
  NOTHING RETURNING` statement, no longer reading the connection-wide
  `sqlite3_changes` and `sqlite3_last_insert_rowid`, which another thread's write
  could change (a wrong 409 or a wrong `group_id`).

- `Content-Type` is matched by its media type: `application/json` in any case,
  with optional parameters. `application/jsonp`, `application/json-patch+json`
  and `text/application/json` were accepted by a substring match and are now 415.

- `docs/api.md` said two simultaneous requests for one new group name both
  succeed; one succeeds and the other gets 409.

- A query `limit` larger than the route maximum now clamps however large it is
  (`limit=2147483648` was 400); zero and malformed values stay 400.

- `POST /api/groups` decides its `409` with one atomic insert instead of a list
  followed by an insert, in both stores (`Store::create_group_if_absent`).

- `PUT /api/views/:id` checks agent existence only for agents it adds and
  validates only the fields it supplies, so a stale or legacy view can be
  renamed or re-saved. Collector `group_ids` are checked only for callers whose
  `group_ids` are applied (global roles).

- A repeated config key is validated only at its last occurrence, and an error
  names that line. On the BSDs the legacy `/etc/thewatcher` config is used only
  once the preferred file is known to be absent; an unreadable preferred path
  is reported.

- The dashboard reads every page of `/api/alerts` and `/api/alerts/unacknowledged`
  (`limit`/`offset` until a short page), so more than 1000 alerts are all shown.

- The store delete cascade and view rewrite check their SQLite bind results.

- REST API errors are consistent: a malformed numeric id in a path or
  query (`/api/alerts/abc/ack`, `?limit=x`) is a 400 and an unknown id (alert,
  agent, user, window, silence, runbook, view, or an agent or group named in a
  body) is a 404, where before they were an empty 500, a 400 carrying exception
  text, or a silent success. A duplicate user or group name is a 409. Every
  error is `{"error": "<message>"}` and a server fault is a generic
  `internal error` (#67).

- Input limits are now one shared set (`server/api_validation.hpp`) applied on
  every endpoint: maintenance, silence and window reasons, silence agent and
  indicator, timestamps, collection interval, readings, list sizes, view name
  and agents, runbook url and notes, settings webhook URL (#69).

- Approving an agent with an invalid body no longer leaves it approved without
  groups; the body is validated first (#67).

- `/api/alerts` and `/api/alerts/unacknowledged` filter by the caller's groups
  and page (`limit`, `offset`, default and maximum 1000) in one SQL query,
  and ack, archive and the bulk routes look alerts up by id instead of loading
  the whole table. One undecodable metrics row is skipped and logged instead
  of failing `/api/metrics` (#68).

- Deleting an agent also deletes its silences, maintenance windows and
  agent runbooks and removes its id from views, in one transaction, so an
  agent that re-enrolls with the same id starts clean (#146).

- `GET /api/settings` no longer fails with a 500 when a stored numeric setting
  is corrupt, and `/api/uptime` no longer divides by zero for an agent with a
  stored interval of 0 (#67).

- Error statuses now separate the client's mistakes from server faults:
  validation errors stay 400, a database failure in a mutation handler is a
  logged generic 500 instead of a 400 carrying the SQL error, and a duplicate
  username that loses a race is 409 (the store raises a typed
  `UniqueViolation`) (#67).

- Views reject an `agent_ids` that is not an array and answer 404 for an
  agent or group that does not exist, `bulk-ack` rejects a non-string `note`,
  and approve rejects a body that is not a JSON object (#67, #69).

- Deleting an agent no longer silently skips a view whose stored config is
  malformed: a config that mentions the agent fails the delete and rolls it
  back (#146).

- The SQLite store checks the result of the view scan, alert query and
  single-alert lookup: an error is raised instead of being read as "no more
  rows", so a failed scan during agent delete rolls the delete back (#146).

- On Windows the default server config path is no longer guessed from the
  `ProgramData` environment variable or a fixed `C:\ProgramData` when the
  shell call fails; the server stops and asks for `--config` (#58).

- Server config values are validated at load with errors that name the key
  and line (`API_PORT: not a number (line 3)`): port range, offline interval
  range, `DB_TYPE`, a Postgres DSN, and a complete, matching CURVE keypair.
  Unknown keys log a warning. The Windows default path no longer reads an
  uninitialised buffer if the shell call fails (#58).

- Silences on `disk`, `network` and `process` never matched real alerts, which
  are named `disk:<mount>`, `network:<interface>` and `process:<name>`. A
  silence on a kind now covers all its indicators, indicator names live in one
  header (`server/indicators.hpp`) that a test checks against the status engine,
  and the old `heartbeat` and `processes` spellings still match (#151).

- Runbook URLs are validated (http and https only) when created and again before
  they are attached to an alert, so `javascript:` links cannot be stored or
  rendered. The check parses the scheme and authority (host, optional port, no
  userinfo) instead of matching a prefix (#11).

- A stored runbook URL that fails validation no longer hides a valid lower-
  precedence runbook, and a custom indicator such as `Auth` no longer matches
  `Auth:Failure` (only built-in kinds match by prefix) (#53).

- Offline (`Heartbeat`) and log-match alerts now get their runbook link; webhook
  delivery for them is #52 (#53). The alert pipeline resolves the link for
  every alert with the same precedence and URL validation, applies silences by
  indicator kind in its single silence check, and the webhook payload carries
  the agent's `runbook_markdown`.

- Dashboard: `ActionButton`, `AgentConfigModal` and `StatusHistoryModal` held
  Windows-1252 bytes for "…" and "—", which `vite build` rejects as invalid
  UTF-8. They are UTF-8 again, and a new test fails whenever any file under
  `dashboard/src` is not valid UTF-8, whatever its extension, since vitest
  decodes such files without complaint. Only binary assets (images, fonts,
  media) are skipped.

- `POST /api/alerts/:id/ack` and `DELETE /api/alerts/:id` answer 404 for an id
  that does not exist (archived alerts count as existing) and keep 403 for an
  alert of another group.

- A Configure save with a stale revision gets 409 even when its membership list
  is out of date; a runbook edit takes the Configure lock so it cannot be
  reverted by a save that read the agent earlier.

- Views written before group scoping have their group copied from the view
  config into the group column at startup, so the store's list finds them for
  the group's members (SQLite and PostgreSQL).

- Dashboard: a bookmarked view with a failed views load shows Retry on
  Monitoring, an agent id such as `constructor` can no longer break approval,
  and renaming a group operator's ungrouped view keeps it ungrouped.

- `POST /api/agents/:id/reject` answers 404 for an unknown agent and 409 for an
  agent that is not pending, instead of 200. It no longer removes a ZAP key
  (a pending agent has none). `Store::reject_agent` now returns whether it
  rejected the agent.

- Group-scoped users can see and open public and ungrouped views, including
  their own. View visibility is decided in the API only, and legacy views whose
  group is stored only in the view config are matched too (#60).

- Group admins and operators can edit and delete the views of their own groups
  (#61).

- The Configure save no longer drops `group_ids` silently: a group user who
  changes an agent's groups gets a 403, unknown group ids are a 400 (also for
  `POST /api/agents/:id/groups`, which answers 404 for an unknown agent), and
  the config, the runbook and the groups are saved in one transaction (#62).

- The Configure modal no longer overwrites a concurrent edit: saves carry the
  `config_revision` the modal opened with and a stale one is refused with 409.
  The Group control is now a set of checkboxes, so extra memberships survive an
  edit (#112).

- A global viewer can read pending enrollments and silences, and group users
  see all-agents (`*`) maintenance windows, read only (#66).

- The Pending Enrollments list has a group picker (default: no group)
  instead of always approving into the first group, and a `#view-N` bookmark to
  a missing view is cleared with a notice (#63, #60).

- The role x route policy is documented in `docs/authorization.md` and
  enforced by a table-driven test over every route (#71).

- `SynchronizedStore` forwards `has_open_alert`, and the per-agent
  `mark_agent_offline`, `latest_status_per_indicator` and retention
  `prune_*_before` calls (#46, #43, #76), under its lock.

- A successful DISCONNECT, PAUSE or RESUME ACK is applied by
  `apply_command_ack` through the server's one `StatusEngine`, so the engine's
  maintenance state stays in step with the stored flag. A PAUSE ACK keeps the
  maintenance reason and expiry the API stored before sending the command;
  only an agent not yet in maintenance gets open-ended `command` maintenance.

- Fixed a use-after-free in the agent: `RESTART_COLLECTORS`, `GET_STATUS` and
  `CONFIG_UPDATE` ran on the IO thread while the collection thread used the
  collectors. The collection thread is now their only owner and applies
  posted requests between passes; the raw `log_collector_` pointer and the
  `dynamic_cast` are gone (#87, part of #100).

- Fixed Ctrl-C hanging the agent on Linux/BSD: a blocking send under the
  outbox lock, a stop request erased by `start()`, a race between `stop()` and
  thread creation, and 10-15 s uninterruptible enrollment waits. Sends are
  non-blocking, the outbox is bounded (metrics are dropped oldest-first,
  heartbeats first out), one stop source is never reset, and enrollment stops
  within about 100 ms (#83).

- A `DISCONNECT` command now makes the agent process exit (and the Windows
  service stop) instead of idling with no threads (#85).

- The agent validates the collection interval (1-3600 s), heartbeat interval
  (1-60 s) and process limit (1-1000) in the config file, `CONFIG_UPDATE` and
  commands, rejecting out-of-range values naming the key; command integers
  are narrowed with a range check; the server REST API enforces the same
  ranges (#88).

- Heartbeat and interval changes apply at once, heartbeats run on their own
  timer and top the outbox, config is requested on connect and every 10 s
  (also while paused), and the agent reports connected only after the real
  handshake (#89).

- Added agent lifecycle, shutdown, heartbeat and config validation tests
  (part of #101). Tests join their threads with `std::jthread` (part of #100).

- The network collector reports 64-bit counters on Windows (`GetIfEntry2`),
  so throughput is no longer 0 at counter wraparound, and counts non-unicast
  packets. A counter reset no longer reports 0 throughput (#91).

- The Linux network collector reports each interface's IPv4/IPv6 address,
  MAC and real link state (`IFF_UP`/`IFF_RUNNING`) through `getifaddrs`, so a
  down interface can alert. FreeBSD, OpenBSD, NetBSD and DragonFly now have a
  network collector (`getifaddrs` with `if_data` counters). The BSD code was
  not compiled locally (#92).

- Interface error and drop counts are sent as the change since the previous
  sample instead of totals since boot, and the dashboard marks Network red
  only when the last interval had 10 or more errors/drops, so it no longer
  stays red until reboot (#152).

- The default network evaluation (no explicit config) skips loopback, BSD and
  Windows pseudo interfaces and interfaces that are down, in the status engine
  and the dashboard. Interfaces named in the collector config are still
  evaluated, and a down one is red. `NetworkMetrics` gains an `is_loopback`
  field (#57). Windows loopback adapters are now reported (flagged
  `is_loopback`) so a config can select them, and the dashboard's primary IP
  skips loopback and pseudo interfaces.

- Network collector hardening: IPv6 link-local detection covers all of
  `fe80::/10`; Windows counters are tracked by interface index so a renamed
  adapter keeps its history; an unreadable `/proc/net/dev` skips the sample
  and keeps the baseline instead of producing a huge false delta; if
  `getifaddrs` fails the `/proc` fallback reports interfaces down (#92, #91).

- Signals no longer abort threads on Linux and the BSDs. `SIGINT` and
  `SIGTERM` are blocked in every thread and handled by one watcher thread,
  and ZeroMQ calls interrupted by anything else (`EINTR`) are retried
  instead of throwing, in the server loop, the ZAP handler, the agent I/O
  loop and agent enrollment (#84).

- A Windows service Stop that arrives while the server or agent is still
  starting is no longer lost: it is remembered and applied once the worker
  exists. `Server::stop()` before or during startup also stays in effect
  (`run()` used to overwrite it), and a service worker that fails now makes
  the process exit non-zero (#84).

- The server survives a failing loop iteration (a database error, a
  corrupt stored setting such as `escalation_timeout_seconds` or
  `reports.hour`): it logs, backs off and retries, and a non-numeric
  setting uses its default. After 50 failures in a row it exits. The
  foreground server now exits `1`, not `0`, after a worker error (#47).

- `ApiServer::stop()` straight after `start()` returns promptly and
  `stop()` without `start()` is harmless; regression tests added. The
  bind-failure part of #50 was fixed by #138 (#50).

- Windows service command lines quote arguments with the
  `CommandLineToArgvW` backslash rules, so a path ending in `\` or a value
  with an embedded `"` no longer swallows the following arguments (#161).

- The Windows service helpers close their `SC_HANDLE`s through an RAII
  wrapper (part of #100), and the test server runner uses `std::jthread`.
  The stop/start/run deadline tests use a new `test_support/background_call.hpp`
  helper instead of `std::async`.

- Log files are no longer truncated on every start (#99). A failed
  rotation (a rename or remove error) no longer truncates the live log: the
  logger keeps appending and writes a warning (#99).

- A service Stop that arrives before the agent starts is no longer cleared by
  `Agent::start()`; the agent's stop state is sticky. `--install-service` now
  forwards `--log-level` to the service command line for both binaries, and
  agent ZeroMQ sends, like receives, retry on `EINTR` (#84, #99).

- `meson-build.cmd` locates Visual Studio 2022 or newer with `vswhere.exe`
  instead of a hard-coded "18" BuildTools path, uses an already-available
  `cl.exe`, and says what to install when none is found. Its failure
  handling was broken: `|| exit /b %ERRORLEVEL%` expands the stale value
  while the line is parsed, so a failed `meson setup` still exited 0. Every
  step is now followed by `if errorlevel 1 exit /b %ERRORLEVEL%` on its own
  line, which reports the real exit code (#124).
  The wrappers only pass `--reconfigure` to an already-configured build
  directory.

- The documented `meson test` names were executable targets, not test names
  (`config_test`, `store_test`, `server_agent_integration_test`); README.md
  and the docs now use the real names (`server_config`, `store`,
  `server_agent_integration`, ...) (#132).

- Build and CI descriptions match the scripts and wraps: Windows CI comment,
  Linux Meson install via pipx/venv, libcbor sourced from GitHub with a
  local overlay (#136).

- The BSD setup script no longer pins package versions that go stale
  (`py39-pip`, `gcc%11`, `autoconf-2.71`, `python311`); it uses unversioned
  names, picks the newest libpq client, and installs the rest of the
  optional packages one by one (#129).

- `meson.build` no longer silently prefers system libzmq/libsodium over the
  documented local static subprojects; a wrongly wired `cppzmq` on that
  path is gone too (#125).

- PostgreSQL store parity (#74 #75 #77 #80 #81 #82, part of #12):
  - `get_metrics_in_window` returns the newest 2,880 rows, oldest first, on
    both backends. SQLite used to return the oldest 2,880 and PostgreSQL
    returned all rows, so the anomaly baseline was built from stale or
    different data. The limit is a parameter; a limit of 0 or less returns
    no rows on every backend (it was "unlimited" on SQLite and an error on
    PostgreSQL) for `get_metrics`, `list_status_history` and
    `list_log_matches` too (#74, #80).
  - PostgreSQL status history orders by `created_at DESC, id DESC`, so two
    transitions in one millisecond have a defined "latest" (#75). Ties are
    broken by id in the other list queries (agents, silences, log matches,
    views, runbooks, maintenance windows) on both backends (#80).
  - `list_groups` and `list_users` sort by name in byte order on both
    backends (PostgreSQL used the id order and its database collation);
    `active_maintenance_windows` is ordered on PostgreSQL; `latest_metrics`
    returns exactly one row per agent when the newest timestamps tie;
    `create_session` replaces an existing token on PostgreSQL as on SQLite
    (it used to keep the old row) (#80).
  - New indexes: `metrics(timestamp_ms)`, `alerts(agent_id, indicator,
    deleted_at)`, `agent_groups(group_id)`, `user_groups(group_id)`,
    `sessions(expires_at)`, `sessions(user_id)`. `prune_metrics_before`
    deletes in batches of 5,000 rows (#77).
  - The PostgreSQL store reconnects (`PQreset`, three attempts) instead of
    failing every call until the process restarts: reads are retried once on
    the new connection, a write that dies with the connection is reported,
    not repeated. Migrations use `current_schema()` instead of `public` and
    `ADD COLUMN IF NOT EXISTS`, run in one transaction under a
    transaction-scoped advisory lock so nodes starting together do not race,
    and the default-admin bootstrap is atomic. A database from before the
    per-indicator threshold columns existed now gains them (it failed on the
    first `get_agent`) (#81).
  - The PostgreSQL tests no longer skip silently or share a database: see
    Added (#82).
  - The server's periodic scan (offline marking, dead-agent alerts,
    escalation, maintenance windows, report) catches store errors, logs them
    and retries on the next tick; a database error used to leave `run()` and
    stop the server. `docs/ha-topology.md` no longer says failover loses no
    data: committed data survives, an in-flight write can fail (#81).
  - The PostgreSQL test DSN helper accepts both libpq DSN forms: a
    `postgresql://` URI gets `options` as a URL-encoded query parameter
    instead of a keyword (#82).
  - The PostgreSQL reconnect tests now cut the connection while a write, a
    read and a transaction are in flight (test seam
    `PostgresStore::set_statement_hook`), and assert the documented policy:
    an in-flight write fails and is not repeated, an in-flight read is
    retried, a transaction fails and rolls back, and the next call
    reconnects (#82).
  - `store_postgres_suite` with no PostgreSQL server now shows as a Meson
    SKIP (exit code 77) instead of a FAIL: Catch2 exits with 4 when every
    test case is skipped, and the PostgreSQL test `main` maps that to 77.
    `THEWATCHER_REQUIRE_POSTGRES=1` still turns it into a failure (#82).

- Dashboard: errors are no longer lost or disguised. API errors keep the
  HTTP status and the server's message (`ApiError`); a failed action shows
  that message (page banner, or inline in the form or dialog that started
  it) on every page (#104). A failed load is shown as "could not load", never
  as "no data" or an all-clear: a failed required load replaces the page with
  an error and Retry, a failed section (alerts, silences, maintenance, users,
  views, pending enrollments) is flagged and keeps its last good data (#105).

- Dashboard: a 401 from any call returns to the login screen with a "session
  expired" notice and stops polling; the login page warns when it is served
  over plain HTTP, where the `Secure` session cookie is dropped (#106).

- Dashboard: polling skips a tick while a request is in flight, ignores
  responses that a newer request overtook, and pauses while the tab is
  hidden. The archived-alerts list polls on its own timer instead of
  re-fetching on every dashboard poll (#107).

- Dashboard: Settings no longer falls back to built-in defaults when loading
  fails, so Save cannot overwrite the real settings; it shows an error and
  Retry instead (#108).

- Dashboard: forms and dialogs (silence, maintenance, group, user, view,
  password, acknowledge, settings, runbook) keep their input and stay open
  when a save fails (#166).

- Dashboard: review fixes for the error handling. A slow startup session probe
  can no longer overwrite a newer sign-in; an overtaken older load can no
  longer become the snapshot a failed section falls back to; a failed refresh
  after a successful change no longer reports the change as failed (and so
  cannot invite a duplicate); metric history and log matches load and fail
  independently; Settings is locked while a save runs; acknowledge, agent
  configuration, password and view dialogs cannot be dismissed while saving
  and drop their old error on close; the groups load failure is flagged on
  Monitoring and Views; and the runbooks page shows "Loading" instead of "No
  runbooks configured." before its first load; a failed reload after a successful
  change is now actually reported (`refresh()` returns the load error); modal
  backdrops are marked `role="presentation"` (#104, #105, #106, #166).

- Dashboard: an action stays busy until its post-action refresh has settled, so
  a control cannot repeat a create or acknowledge while the result loads;
  `refresh()` coalesces into at most one in-flight request plus one queued
  follow-up instead of starting concurrent requests; and a failed settings
  reload after a successful save keeps the saved values visible with a warning
  (#104, #105).

- Dashboard: overlapping actions no longer clear each other's busy state;
  `runAction` refuses a key that is already running (no second request) and
  `useRunAction` gains `isBusy(key)` (#104, #105).

- Dashboard review fixes: Show archived no longer reads as an empty list while
  loading or after a failed load ("No alerts." only for a loaded empty list;
  a failed load says "Archived alerts are unavailable."), and a successful
  alert action reloads the archived list and drops a request that started
  before it; every page uses the per-key `isBusy(key)` instead of
  `busyAction`, so the view editor's Cancel stays disabled while its own save
  runs even if another action starts; a 401 from a request that started under
  an earlier session no longer signs out a newer one; a saved change whose
  refresh failed is no longer labelled "Action failed"; an inline failure whose
  form has closed or unmounted is shown in the page banner instead of being
  lost; and Settings tracks only the fields the user changed, so a reload
  cannot be overridden by untouched values (#187).

- **Behaviour change:** signing out keeps the user signed in until the server
  confirms. A 401 counts as signed out; any other failure shows "Sign out
  failed, and your session is still active" with Try again, instead of
  clearing the screen while the session cookie may still be valid (#187).

- Dashboard: `usePolling` aborts the in-flight request on cleanup, unmount and
  when polling is disabled, passing an `AbortSignal` to the fetcher (an abort is
  never shown as an error, a late response is still ignored, and a fetcher
  that ignores the signal still works); it also gains `reload()` to replace an
  out-of-date request. The API functions the polling callers use take an
  optional `signal` (#187, #190).

- Dashboard: destructive actions (delete agent, user, view, maintenance
  window; bulk archive) now ask for confirmation in a dialog that names the
  target (#109).

- Dashboard: Alerts bulk actions only count and act on alerts that are on
  screen, and the agent filter lists agents that only have archived alerts
  (#110).

- Dashboard: an expanded Monitoring row refreshes its metric history and log
  matches on the poll interval, with cancellation and per-part errors (#111).
  Archived alerts no longer refetch on every render; the polling hook fixed
  that earlier.

- Dashboard: clicking a component status dot no longer expands or collapses
  its row; hidden alerts are dropped from the Alerts selection instead of
  returning when the filter is cleared; and collapsing a Monitoring row aborts
  its in-flight history and log requests (`fetchMetricHistory` and
  `fetchLogMatches` take an optional `signal`) (#190).

- Dashboard: runbooks render numbered lists, inline code, bold, italic, line
  breaks and links with parentheses in the URL, still without injecting HTML
  (#113).

- Dashboard: health shows the status engine's verdict instead of classifying
  the latest sample, so a one-sample spike is not red when no alert is raised;
  an offline host reads Offline in the row as in the counter (#114).

- Dashboard: accessibility: a shared accessible dialog, keyboard row
  expansion, status in words on component dots, labelled icon buttons and
  selects, `aria-current` tabs, visible focus, `autocomplete` on login, and an
  accessible info tooltip replacing `title=` help (#115).

- Dashboard: every dialog, the Configure modal included, is now a native
  `<dialog>` opened with `showModal()`. It replaces the clickable backdrop `div`
  and `role="dialog"` panel that Sonar flagged (S6848). The browser makes the
  page behind it inert, so the scripted Tab trap is gone. Escape, backdrop click
  and focus in and back work as before, and the look is unchanged
  (`::backdrop`). A backdrop click now needs both the press and the release
  outside the dialog, so dragging a text selection out of a dialog no longer
  closes it. Escape inside an open info tip no longer also closes the dialog
  in a real browser.

- Dashboard: a view filter whose view was deleted or is not visible is dropped
  instead of showing an empty fleet (#165).

- Dashboard: components with nothing monitored (no disks, interfaces or process
  watches) no longer hold a healthy host in Warning (#167).

- Dashboard: the maintenance button no longer sends a hard-coded reason; the
  operator can enter one (optional).

- Dashboard: time is read through a clock hook, not during render, and the
  `react-hooks` warnings in the files touched are fixed.

### Changed

- `SynchronizedStore` forwarders take the store's lock through
  `lock_for_call(__func__)`, which holds the mutex only through a
  `std::unique_lock`: it tries the lock and, if another call holds it, blocks
  by constructing a new one, never by a bare `lock()`. A test seam,
  `set_lock_observer`, is told with the method's name when a call waits for
  the lock and when it takes it, so race tests can prove that two calls
  overlapped instead of inferring it from sleeps. Production installs no
  observer and takes the same path without the reports. `store_concurrency`
  checks the events exactly: `Acquired` alone for an uncontended call,
  `Waiting` then `Acquired` for a call that arrives while another holds the
  lock.

- Log files default to `INFO` instead of `TRACE`, are appended to, and
  rotate by size (default 10 MiB, 5 backups). New `LOG_LEVEL`,
  `LOG_MAX_SIZE_MB` and `LOG_MAX_FILES` config keys and a `--log-level`
  option on both binaries; set `LOG_LEVEL=trace` to get the old output (#99).

- **Behaviour change:** `/api/alerts` returns at most 1000 alerts per request
  (newest first); use `limit` and `offset` to page. `limit` values above a
  route's maximum are clamped and non-numeric or non-positive values are
  rejected with 400 (#68, #67).

- **Behaviour change:** a negative `OFFLINE_AFTER_SECONDS` and a half-set or
  mismatched `SERVER_PUBLIC_KEY`/`SERVER_SECRET_KEY` now stop startup. `0`
  still disables offline detection, with a warning (#58).

- The default server config path on FreeBSD, OpenBSD, NetBSD and DragonFly is
  `/usr/local/etc/thewatcher/TheWatcherServer.conf`; an existing
  `/etc/thewatcher` config is still used when the new file is absent (#58).

- Alert runbook links now follow a documented precedence: an agent's own
  runbook beats a global one, and within each the exact indicator beats its
  kind (`disk` for `disk:/`), which beats `*`. Alerts and webhook payloads carry
  the matched `runbook_url`, and webhook payloads also carry the agent's
  `runbook_markdown`. Operators can create and delete runbook links for agents in
  their groups; global links stay admin-only. The runbooks table is kept as the
  link store, so existing rows keep working (#53, #11).

- The dashboard has a Runbooks page, shows an alert's runbook link, and builds
  the Silences indicator picker from the new `GET /api/indicators` (#53, #11, #151).

- **Behaviour change:** `POST /api/agents/:id/approve` now requires a JSON body
  with `group_ids` (use `[]` for no group). A request without it is a 400.
  `GET /api/agents` returns a `config_revision` per agent and
  `POST /api/agents/:id/collector_config` accepts it back (#63, #112).

- `GET /api/silences` and `GET /api/pending-enrollments` need a viewer role
  rather than an operator (#66).

- **Protocol:** frames carry a protocol version (`proto::PROTOCOL_VERSION` =
  2, element 5 of the frame array; a frame without it is version 1), and every
  decoder accepts longer arrays and ignores unknown trailing fields, so later
  additive changes stay compatible in both directions. A frame with an
  unsupported version is rejected with an explicit error. See
  `docs/architecture.md`. Releases before 0.9.0 need exact array lengths and
  cannot read 0.9.0 agents' frames, so upgrade the server before the agents
  (#102).

- `-Dsystem_zeromq=true` opts in to pkg-config libzmq (>= 4.3.2) and
  libsodium (>= 1.0.18); it fails when they are missing, and cppzmq always
  comes from its wrap (#125).

- Every pip install in CI and in the BSD setup script is binary-only
  (`--only-binary :all:`) and pinned (`meson==1.11.1`, plus `ninja==1.13.2` in the Windows CI job). The BSD
  setup script pip-installs only Meson, because PyPI has no BSD wheels for
  Ninja, and the sanitizer job installs Meson into a venv (PEP 668). The
  version checks no longer take paths from the command line:
  `check_version_consistency.py` derives the repository root from its own
  location and `check_binary_version.py` receives fixed names (`server`,
  `agent`) resolved against the Meson build root (#122, #127).

- Catch2 and cppzmq test suites are disabled, and the wrappers and CI run
  `meson test --suite thewatcher`, so third-party suites no longer run with
  ours (#126).

- Tests: `server_uninstall_order_test` keeps its scratch tree in the build
  directory instead of the system temp directory. Only
  `private_directory_test` still needs another base, because every ancestor
  of its scratch path must pass the private-directory check.

### Added

- A lock rule check: every lock must be held through an RAII wrapper
  (`std::scoped_lock`, `std::lock_guard`, `std::unique_lock`,
  `std::shared_lock` or a project RAII type). `scripts/check_raii_locks.py`
  fails on a bare `lock()`, `unlock()`, `try_lock()` or `lock_shared()` call
  (and their variants), `std::lock`/`std::try_lock`, or an OS lock function
  such as `pthread_mutex_lock` or `EnterCriticalSection`. Comments and string
  literals are ignored. An exceptional case passes only with a
  `// raii-lock-exception: <reason>` comment on the same line or a
  comment-only line above. It runs as the `RAII locks` CI job and as the
  meson `lint` tests `raii_locks_checker` and `raii_locks`, so every platform
  build checks it too (docs/development.md).

- `-Dpostgres=auto|enabled|disabled` Meson feature option (default `auto`);
  `enabled` fails configuration without libpq. The setup scripts install
  libpq, the docs list the package per platform, and CI builds with
  `-Dpostgres=enabled` (#123).

- `TheWatcherServer --version` and `TheWatcherAgent --version`. The version
  comes from `meson.build` through `common/version.hpp`; the server also
  reports whether PostgreSQL support is compiled in. A `version_consistency`
  test and a CI job check `dashboard/package.json`, `package-lock.json`,
  `packaging/windows/TheWatcher.iss` and `CHANGELOG.md` against it (#127).

- CI job `Linux (ASan + UBSan, debug)` runs the whole suite with
  AddressSanitizer and UndefinedBehaviorSanitizer in a debug build. The
  bundled libsodium is not instrumented (Argon2 under ASan made password
  hashing take seconds) and Meson timeouts are scaled; no sanitizer finding
  was reported by the existing suite. `login_rate_limit` assumes real-time
  windows and fails under the slowdown, so it is also in a `timing` Meson
  suite: the job runs `--suite thewatcher --no-suite timing`, then
  `--suite timing` as a separate informational step (#122). Selecting by
  suite replaces filtering `meson test --list` output, whose name format
  changed in Meson 1.11 and let the test back into the blocking step.

- Users can be edited: `PUT /api/users/:id` changes a user's role and/or groups,
  and the Users page has an Edit dialog. Group admins can now edit, disable,
  enable and delete the users of their own groups (group-scoped users only; a
  change to a user who is also in another group is limited to the admin's own
  groups). The Password button now follows the server rule (global admin or the
  user) (#64).

- The agent IP address (the peer address the server saw, not necessarily the
  agent's own behind a NAT or proxy) is stored on the agent record, with a
  migration for SQLite and PostgreSQL, refreshed on every data-plane frame and
  at enrollment, returned as `ip_address` by `/api/agents` and
  `/api/pending-enrollments`, and shown on the Monitoring, Agents and Pending
  pages (#65).

- Data-plane tests: every frame type through a running server with CURVE
  keys, ZAP over a real CURVE connection, command dispatch and ACK, stale
  sessions, reconnect handover and hostile strings. Maintenance flows are
  tested only as far as the PAUSE/DISCONNECT command entry points (#59).

- `store_test.cpp` runs against PostgreSQL as well: the new
  `store_postgres_suite` meson test builds the same scenarios with a
  `PostgresStore` in a private schema per scenario. `store_postgres` holds
  PostgreSQL-only scenarios: legacy-schema migration, non-public schema,
  concurrent node start, reconnection, rollback on a cut connection, two
  nodes sharing state, the heartbeat-alert race. Without a server they skip
  visibly (meson exit code 77); `THEWATCHER_REQUIRE_POSTGRES=1`, set in CI,
  turns an unreachable server into a failure. `meson.build` no longer
  overrides `THEWATCHER_POSTGRES_TEST_DSN` (#82, part of #12).

- Dashboard UI behaviour tests with React Testing Library and jsdom (exact
  devDependency versions): role gating, action and load errors, 401 to login,
  polling guard and hidden-tab pause, Settings after a failed load, and forms
  after a failed save (#118).

- `GET /api/agents` returns `indicator_status`, the status engine's latest
  status per indicator (the newest row of each, however long ago it
  changed), so the dashboard can show what alerting acted on (#114). Adds
  `Store::latest_indicator_status_all`, which reads it for all agents in one
  query (`MAX(id)` per agent and indicator).

- Dashboard Settings: status history, alerts and log matches retention fields
  (shown disabled and not sent until the server supports them, #174), and a notice when an Alerts list
  reaches the server's 1000-alert cap.

- `docs/api.md`: a reference for every REST route (role, request and response
  shapes, error codes, limits, paging). The README index now lists it, the
  threat model and the HA topology guide (#134).

- Store methods `query_alerts` (filter, group visibility, paging) and
  `get_alert` for SQLite and PostgreSQL (#68).

## [0.9.0] - 2026-11-27

### Security

- Login throttling no longer lets a client-supplied or malformed
  `X-Forwarded-For` / `X-Real-IP` choose or poison the throttle bucket.
  `TRUSTED_PROXIES` now accepts CIDR ranges, `X-Real-IP` is preferred, all
  `X-Forwarded-For` lines are read (any empty or invalid entry makes the header
  malformed), and a malformed forwarded address gets
  its own bucket instead of the proxy's address. This only holds if the
  trusted proxy overwrites or strips any client-supplied `X-Real-IP` and
  `X-Forwarded-For` (#153).

- Unknown and disabled usernames are verified against a dummy Argon2 hash to
  reduce timing-based username enumeration (not eliminate it), and the login rate
  limit check and failure count are one atomic step, so concurrent guesses
  cannot exceed the limits (#154).

- Sessions are revoked when a password changes (the caller's own session is
  kept on a self-service change), and when a user is disabled or deleted;
  expired sessions are purged periodically. New store methods
  `delete_sessions_for_user` and `delete_expired_sessions` (SQLite and
  PostgreSQL) (#145).

- Authentication and authorization events are audit logged as `AUDIT` lines
  at NOTICE: login success/failure/lockout, logout, every 403, user
  create/disable/enable/delete, password change and session revocation (#70).

- Hardened the new login and session code after review: a successful login
  releases only its own throttle slot, an empty forwarded header and the
  wrong address family no longer fall back to the proxy address or trust
  the wrong peers, a login that verified an old password cannot create a
  session after a reset or disable, the password change and session
  revocation are atomic, and the dummy hash is generated randomly at startup.
  New store methods `create_session_if_credentials_current` and
  `update_user_password_and_revoke_sessions` (#145, #153, #154).

- Login throttle follow-ups: an attempt that outlives its throttle window no
  longer decrements a newer window's slot (reservations remember the window
  they were counted in), and an empty first `X-Forwarded-For` header line is
  malformed instead of being skipped when the lines are joined (#153, #154).

- Review follow-ups on user and session handling: disabling a user and
  revoking their sessions is now one atomic store operation
  (`disable_user_and_revoke_sessions`), enabling an unknown user id returns
  404, the logout audit line is written only after the session is deleted, an
  invalid entry anywhere in `X-Forwarded-For` makes the header malformed, and
  the expired-session purge rechecks that it is still due and advances its
  clock only on success (#145, #153, #70).

- Enabling a user now relies on a single UPDATE that reports the rows it
  changed (`enable_user` returns a count), so enabling an id deleted a moment
  earlier returns 404 instead of success (#145).

- On PostgreSQL a login now locks the user row (`FOR SHARE`) before inserting
  its session, and the password reset and disable run UPDATE then DELETE as
  two statements in one transaction, so a login racing a reset or disable
  can no longer leave a session behind. A password change for a user deleted
  mid-request now returns 404 instead of being audited as a success
  (`update_user_password_and_revoke_sessions` returns no value for an unknown
  user) (#145).

- The agent no longer trusts the server key in an enrollment reply: it must
  be 40 Z85 characters decoding to a 32-byte key, and the config writer
  refuses any value containing CR or LF. Before, a crafted key could inject
  `SERVER_ADDRESS` or `ALLOW_INSECURE` lines into the saved config (#148).

- The agent config is now written atomically through an owner-only temporary
  file and renamed over the old one; write errors are reported. On Windows the
  file gets a protected DACL (SYSTEM, Administrators, owner) instead of the
  parent directory's inherited rights (#149).

- Fixed a server crash (NULL dereference) and heap over-read when a metrics
  or collector-config payload has a CBOR `null`/`true`/`false`/`undefined`
  or a half/single-precision float where a double is expected. All float
  widths now decode; simple values are rejected (#139).

- Fixed an agent crash when a monitored log has a long line: `std::regex`
  recursion overflowed the thread stack (about 40 KB was enough). Only the
  first 4 KiB of a line is matched, and matching runs on a helper thread
  with a fixed 64 MB stack (#140). A match that lies only after the first
  4 KiB of a line is no longer reported, and `$` does not match at the cut.
  A pattern that nests groups more than 16 levels deep is skipped with a
  warning; 100 nested groups overflowed the 64 MB stack.

- **Behaviour change:** the data plane no longer trusts the ROUTER routing
  id. Agents no longer set it (libzmq generates one), and the server sends
  commands only to the connection that last sent an authenticated frame for
  that agent. Before, another approved agent could connect with a victim's
  agent_id as its routing id and receive the victim's commands or block its
  connection. A command for an agent that has not sent a frame since the
  server started is now dropped and logged (#141).
  **Upgrade order:** upgrade the server before the agents. A server older
  than this release sends commands to the routing id `agent_id`, which this
  agent no longer sets, so its commands do not reach upgraded agents. A
  server from this release still works with 0.8.0 agents.
  The server also forgets an agent's route when the agent is marked
  offline.

- The webhook URL check rejects non-canonical IPv4 forms that the resolver
  still reads as addresses (octal `0251.0376.0251.0376`, hex `0x7f000001`,
  decimal `2130706433`, short `127.1`, `0`, trailing dot) and IPv6 forms
  that embed or translate to IPv4 (`::a.b.c.d`, `::ffff:0:a.b.c.d`, NAT64
  `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4 `2002::/16`), plus `fec0::/10`
  and `100::/64` (#142).

- The browser Origin check accepts the loopback exception only for real
  `127.0.0.0/8` addresses; DNS names such as `127.attacker.example` no
  longer match (#164).

- Changing your own password now requires `current_password` in the
  `PUT /api/users/:id/password` body, for every role including a global
  admin. A missing or non-string value is 400; a wrong value is 403 and
  changes nothing. A global admin resetting another user's password needs no
  current password. Wrong guesses count against the login throttle under the
  login keys, so a stolen session cannot brute-force the password, and are
  audited as `password_change` `failure` (or `locked_out`, 429). The dashboard
  asks for the current password only on your own account, and now shows the
  server's reason when a change is refused (#145).

- Review follow-ups on the password change and sessions (#145): a username
  containing a NUL byte is rejected at login and user creation (it bypassed the
  login throttle keys); a self-service password change is applied only if the
  stored hash is still the one that was verified, in one transaction with the
  revocation, and an admin reset that landed first makes it fail with 409 (new
  Store method `update_user_password_if_current_and_revoke_sessions`);
  enabling a user revokes leftover sessions only on a real disabled-to-enabled
  change and a repeated enable is harmless (new Store method
  `enable_user_and_revoke_sessions`); a wrong current password is audited only
  as `password_change` `failure`; expired sessions are also purged by the
  server's periodic job; the SQLite session transactions use the RAII guard so a
  failing ROLLBACK cannot mask the original error; on PostgreSQL
  `set_agent_groups` and `set_user_groups` lock the parent row first, so two
  concurrent replacements cannot leave the union of both sets. The dashboard
  keeps the Change Password form open and shows the server's reason when a
  change is refused, hides the Password button on other users' rows unless you
  are a global admin, and stops waiting for an error body after two seconds.
  The form's fields are locked while it saves, and an answer that arrives after
  the form was closed (or replaced by a new one) is discarded instead of
  reopening or overwriting it. The rolled-back-reset test now holds the reset
  inside its store call with a SQLite write lock and sends a real
  `/api/login` while it is held. A new test seam, `SynchronizedStore`'s lock
  observer, reports when a call waits for the store's lock and when it takes
  it, so the test proves rather than infers that the reset held the lock and
  the login waited for it. It then checks that the login's session survives
  the rollback. A new test checks that `make_store` always returns a
  `SynchronizedStore`. `lock_for_call` holds the store's mutex only through a
  `std::unique_lock` (a held lock is waited for by constructing a new one, not
  by a bare `lock()` in a branch), and production takes the same path as tests
  with the reports skipped. `store_concurrency` checks the observer's events
  exactly: `Acquired` alone for an uncontended call, `Waiting` then `Acquired`
  for a call that arrives while another holds the lock.
  The PostgreSQL lock tests check that the fixture connection blocks the exact
  backend under test (new `PostgresStore::backend_pid`), so an unrelated lock
  wait no longer counts. The `auth_sessions` suite gets a 120-second test
  timeout like `login_rate_limit`, because its real Argon2 work exceeded
  meson's 30-second default on the Linux and FreeBSD CI runners.

- A self-service password change is now also refused when the account was
  disabled, or the session that sent it ended, between the current-password
  check and the update: the one UPDATE also requires the user to be enabled
  and the caller's session to exist. The answer is 401, nothing changes and
  `password_change` `session_ended` is audited (new
  `PasswordChangeResult::Status::SessionEnded`). Before, a disable followed by
  an enable in that window let a session that had been revoked still set a new
  password. The store method's token argument is now the required
  `caller_token`, and it takes a `WallClock` (`std::function<int64_t()>`)
  instead of a fixed time: the caller's session must also be unexpired
  (`expires_at > now`, as `get_session` checks), judged when the change runs,
  not when the request arrived: both stores read the clock once their
  transaction has begun (SQLite then holds the write lock) and again after
  their last statement, just before they commit, and refuse with 401 if the
  session expired meanwhile. On PostgreSQL the change then locks the caller's
  session row `FOR SHARE` before it revokes or commits, so a sign-out of that
  session on another node either commits first, and the change is refused
  with 401, or waits for the change to commit. The lock order (users row, then
  sessions row) matches a disable and an admin reset, and a sign-out locks
  only the sessions row, so they cannot deadlock.
  The PostgreSQL expired-session purge now skips rows another transaction
  holds (`FOR UPDATE SKIP LOCKED`) and leaves them to a later purge, so it
  never waits behind a password change. A request's session lookup reads the
  clock again after its purge, so a session that expired while the purge
  waited is refused rather than accepted. The purge-spacing test waits for a
  lock observer to see the purge reach the store instead of sleeping 200 ms.
  Expired-session purges are now spaced five minutes from the
  end of the previous successful purge on a monotonic clock, so a slow purge or
  a wall-clock jump cannot make them run back to back or stop them.
  PostgreSQL now always runs at READ COMMITTED: `postgres::Connection` sets it
  as the session default after connecting and `postgres::Transaction` begins
  with `BEGIN ISOLATION LEVEL READ COMMITTED`, so a stricter default from the
  DSN, role or database cannot turn the store's lock-wait re-checks into
  serialization errors (#145). The isolation test adds its server option
  through libpq's own DSN parser, so it also works when
  `THEWATCHER_POSTGRES_TEST_DSN` is a `postgresql://` URI. The parser's own
  test makes its URI password at run time, so no credential is written in the
  source.

- Session tokens are stored as their SHA-256 (lowercase hex) instead of raw, so a
  database copy or backup no longer contains usable logins. The stores hash
  inside `create_session`, `get_session`, `delete_session`,
  `delete_sessions_for_user` and `create_session_if_credentials_current`;
  the `Store` interface is unchanged. **Upgrading signs everyone out once:**
  on first start the server deletes every existing session and records that in
  `server_settings` (key `session_tokens_hashed`), in the same transaction,
  so it never runs again (SQLite and PostgreSQL). During a rolling upgrade of a
  shared PostgreSQL database, a server still on the old version writes raw
  tokens that the new version ignores until they expire (#145).

### Fixed

- The status engine is now one long-lived object owned by the server instead
  of being rebuilt for every metrics frame, so stale-metric detection and the
  anomaly baseline cache work and metrics are no longer pruned on every frame
  (#43).

- One maintenance state machine now serves manual, timed and scheduled
  maintenance. Entering maintenance marks the agent's real indicators Blue
  (not the phantom `disk`, `network`, `processes`); Blue no longer suppresses
  the first alert after maintenance ends; scheduled windows go through the
  same enter/exit code as manual maintenance (#44).

- Timed manual maintenance (`until_ms`) now ends when its time passes (#45).

- The dashboard `offline_after_seconds` setting now takes effect (the setting
  page shows the real default, 60), and the offline timeout per agent is
  `max(setting, 3 x heartbeat_interval)`, so a slow heartbeat no longer makes
  an agent flap offline (#46).

- Review follow-ups for the status engine: command routes expire with the same
  per-agent offline timeout as the offline scan; an acknowledged PAUSE keeps
  the maintenance reason and expiry set by the API instead of making timed
  maintenance open ended; maintenance resets stale-value clocks; a saved
  `offline_after_seconds` overrides the config value in both directions (0
  disables, a positive value enables even if the config disables it); the engine drops
  state of deleted agents; expiring timed maintenance inside an active window
  hands over to the window without a gap.

- A NaN or infinite reading no longer raises a "grey" alert: Grey means no
  data and never alerts (#55).

- Alerts, status history, log matches, expired silences and ended
  maintenance windows are now pruned by an hourly server job that does not
  depend on metrics arriving. New settings `status_history_retention_days`,
  `alerts_retention_days` and `log_matches_retention_days` (#76).

- All alerts now go through one pipeline that applies maintenance, silences,
  severity validation, de-duplication, the runbook link and the webhook.
  Log-match alerts no longer fire during maintenance, offline and log-match
  alerts now send the webhook and offline alerts honour silences, and 100
  matching log lines leave one open alert (#52).

- Alert webhooks and scheduled reports are delivered by a worker thread with a
  bounded queue and timeouts, so a slow webhook no longer stalls the data
  plane (#48).

- The scheduled report reads its last-sent time at startup, so a restart in
  the scheduled hour does not send it twice. A non-2xx response is a failure
  and is retried with backoff; invalid `reports.*` values no longer throw
  (#49). The `reports.*` settings are documented.

- Commands for an agent that is not connected now get `409` from the API
  instead of being dropped after a success reply, and the ROUTER reports
  undeliverable commands (#54). The check uses the server's live routes, so
  an agent stored as connected before a restart is also refused until it
  sends a frame, and every command route (`command`, `set_interval`,
  `set_process_limit` too) checks it before changing or queuing anything.
  Commands are sent without blocking on a full send queue.

- `GET /api/settings` no longer fails on a malformed `reports.hour` or
  `reports.day_of_week`, and `reports.last_sent_ms` with trailing junk reads
  as never sent (#49).

- An operator DISCONNECT no longer raises a red "Agent has gone offline"
  alert that escalates; the agent is marked operator-disconnected until it
  sends a frame again (#156).

- Added behavioural tests for `ReportGenerator` (part of #137).

- Log tailing (#90): each indicator keeps its own read offset, so two
  indicators on one file both match; a monitor starts at the end of an
  existing file instead of replaying its history as new alerts (a file that
  appears later is read from its first byte); a line the writer has not
  finished is matched whole once it ends; the carriage return of CRLF lines is
  dropped so `$`-anchored patterns match; a replaced, deleted or truncated
  file is read again from its start. A regex engine failure on one line (for
  example MSVC `error_stack`) skips that line and is logged once per poll,
  instead of stalling the file.

- Log patterns that can backtrack exponentially are rejected (#169). The
  server answers 400 when a collector config is saved with one and the agent
  skips it with a warning. Refused: back-references; a repeated group that
  contains a quantifier or alternation, such as `(a+)+` or `(a|aa)*`;
  overlapping unbounded quantifiers back to back, such as `.*.*`; and more
  than three unbounded quantifiers (`*`, `+`, `{n,}`) in one pattern.

- Dashboard: `tsc` no longer writes `.js`/`.d.ts` files into `dashboard/src`
  (`noEmit`), the 21 committed compiled twins are removed, and vitest runs
  only `*.test.ts(x)`. Before, Vite served the stale twins and every test ran
  twice, once from its compiled copy (#103).

- Agent enrollment recovers after a reply timeout: each attempt uses a new
  REQ socket, so a late server is reached without restarting the agent (#86).

- An enrollment reply that cannot be decoded is logged and retried instead
  of terminating the agent (#160). An approved reply with an invalid server
  key or a fingerprint that does not match still stops enrollment with an
  error.

- IPv6 server addresses such as `[2001:db8::1]:5555` are parsed correctly in
  the agent config; an unbracketed IPv6 address is rejected with a clear
  error (#98).

- Alert notes longer than 4,096 bytes are cut on a UTF-8 character
  boundary. Oversize `runbook_markdown` (collector config) and
  `reports_webhook_url` (settings) are rejected with 400 instead of being
  cut. JSON responses replace invalid UTF-8 already stored with U+FFFD, so
  one bad value no longer makes `GET /api/alerts` or `/api/agents` fail for
  every user. The agent, metrics and agent-metrics lists use the same
  serialisation, and so do the alert and report webhook payloads (#147,
  part of #56).

- Agent `--server`, `--enrollment` and `--server-key` overrides are no
  longer written to the config file when the agent saves it after
  enrollment (#150). A `--server-key` override no longer fails enrollment
  against the file's old fingerprint pin.

- Disk usage now matches `df`: `free_bytes` is the space available to
  unprivileged writers, and root-reserved blocks count as used (#158).

- Encoding a frame with an empty payload no longer passes a null pointer to
  libcbor (undefined behaviour reported by UBSan on every heartbeat) (#162).

- The store is now safe to share between threads. `make_store` returns the
  backend wrapped in `SynchronizedStore`, which holds one mutex for every
  call, so HTTP workers, the data-plane thread and the status engine no
  longer interleave statements or transactions on the single SQLite or
  PostgreSQL connection (#73).

- Group assignments on PostgreSQL (`set_agent_groups`, `set_user_groups`) are
  transactional: a failed insert, such as an unknown group id, no longer
  leaves the agent or user with no groups. The configure-modal save
  (`POST /api/agents/:id/collector_config`) is one transaction through the
  new `save_agent_configuration`, so a failure saves nothing (#72).

- SQLite reads no longer report a database error as "no rows": a locked or
  failing database makes `get_session`, `is_silenced`, `has_open_alert`,
  `get_offline_unalerted_agent_ids` and the list calls throw instead of
  returning an empty result (an active silence could be ignored, and alert
  de-duplication could be skipped, creating a duplicate alert). The
  connection now waits up to 5 seconds for a competing lock (#78).

- Bulk acknowledge and bulk delete of alerts run in one transaction on both
  backends, and the dead-agent alert is created with an atomic
  insert-if-absent (#79). On PostgreSQL this runs under a per-agent advisory
  lock, so two server nodes cannot create duplicates once every node runs
  0.9.0. A pre-0.9.0 node does not take the lock: during a rolling upgrade,
  upgrade every node before running them concurrently, or accept that one
  duplicate Heartbeat alert per agent is possible in that window. The offline
  scan reaches it through `AlertPipeline` (`AlertRequest::single_open_heartbeat`),
  so silences, maintenance and the webhook still apply and the webhook is sent
  only when the insert happened. `insert_heartbeat_alert_if_absent` now returns
  the new alert id (0 when a live Heartbeat alert already existed).

- A heartbeat or an API setting no longer rewrites the whole agent row from a
  stale snapshot, which silently reverted a collector config, heartbeat
  interval, runbook or maintenance change saved at the same moment. The data
  plane and API now use narrow setters (`touch_agent`,
  `set_agent_collection_interval`, `set_agent_heartbeat_interval`,
  `set_agent_process_limit`); `upsert_agent` is for enrollment (#51).

- The store owns its database handles with RAII (`sqlite::Connection`,
  `postgres::Connection`), so a constructor that throws no longer leaks the
  connection; prepared statements are movable and transactions use a guard
  that rolls back without masking the original error (part of #100).

- The Windows installer registers the server service with
  `TheWatcherServer.conf`, the file the server actually reads, instead of a
  non-existent `server.json`; the docs name the same file and
  `OFFLINE_AFTER_SECONDS` key (#131). On upgrade the installer stops the
  services (aborting if one cannot be stopped), copies a KEY=VALUE
  `server.json` whose `SERVER_PUBLIC_KEY` and `SERVER_SECRET_KEY` are both
  40-character Z85 keys to `TheWatcherServer.conf` without overwriting an
  existing one, and re-registers the service, so agents keep the same server
  identity. A `server.json` that cannot be converted (either key missing,
  empty or malformed), with no `TheWatcherServer.conf` beside it, makes the
  installer refuse to run before it stops or changes anything, so the server
  never starts without its keypair or without CURVE. The copy is checked again
  and removed if it is incomplete. Config preparation and migration run in
  `PrepareToInstall` and abort the install on failure. Services that were
  running before the upgrade are started again in every outcome: on a
  preparation failure, when the file copy fails or is cancelled, and on the
  new registrations once the install finishes (installers used to leave them
  stopped until they were started by hand or the host rebooted). Service
  registration checks exit codes and retries while the old service is marked
  for deletion; a registration or restart failure shows what to run by hand
  and makes setup exit with code 10 (#131).

- Disk collector (Linux): LVM/device-mapper volumes now report I/O rates
  (`/dev/mapper/<name>` is mapped to its `dm-N` node, and symlinks such as
  `/dev/disk/by-uuid/...` are resolved); loop, snap (squashfs), pseudo and
  bind-mounted duplicates are no longer reported; octal escapes such as
  `\040` in mount paths are decoded so those disks are no longer dropped
  (#96).

- Disk collector (Linux): loop-device filtering, de-duplication and the
  `/proc/diskstats` lookup now all use the device resolved once through
  symlinks, so a `/dev/disk/by-id/...` alias of a loop device is excluded and
  two aliases of one volume are reported once; the reported `device` stays the
  string from the mount table (#96).

- Disk collector (BSD): every real mount is reported through `getmntinfo`
  instead of only `/` (FreeBSD, OpenBSD, NetBSD; not yet compiled on
  OpenBSD or NetBSD) (#93, part of).

- Process collector: a watch longer than 15 characters now matches on Linux
  through the executable basename (`/proc/<pid>/exe`, falling back to
  `argv[0]`); matching is case-insensitive on Windows; a matched process is
  reported under the watch name (#95).

- Process CPU is now percent of one core on every OS (Windows was divided by
  the core count, and Linux/BSD values were clamped to 100); a process using
  two cores reports about 200 (#95).

- Windows process collection opens each process with
  `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`, the rights
  `GetProcessMemoryInfo` documents. If that is denied (protected processes,
  other users' processes) it reopens with `PROCESS_QUERY_LIMITED_INFORMATION`
  only: the process stays listed with its name and CPU and its memory is
  reported as 0 (#95).

- The Toolhelp snapshot, process handles and the Linux `/proc` `DIR*` are now
  RAII-owned (#100, part of).

- Process collector (BSD): FreeBSD owner comes from the uid, not the login
  name; OpenBSD (`struct kinfo_proc`, `p_*`) and NetBSD (`kinfo_proc2`) now
  have their own readers instead of the FreeBSD layout (#93).

- The CPU collector reports a real usage value on its first `update()` and
  after a collector restart. The constructor takes a baseline and the first
  update waits until it is at least 100 ms old. Calls closer than 100 ms to
  the previous sample report the previous result instead of a few-tick
  delta (#97).

- Memory collector swap figures can no longer underflow. Windows reads the
  real page files (`EnumPageFilesW`) instead of the commit limit (#94).
  FreeBSD sums `vm.swap_info` instead of `vm.swap_reserved` (#159). A host
  with no swap reports 0/0/0, and every subtraction is clamped (the Linux
  `used_bytes` too).

- CPU usage is collected on FreeBSD (`kern.cp_time`, `kern.cp_times`),
  OpenBSD (`KERN_CPTIME`, `KERN_CPTIME2`) and NetBSD (`kern.cp_time`), with
  load averages from `getloadavg`. Memory is collected on OpenBSD
  (`VM_UVMEXP`) and NetBSD (`VM_UVMEXP2`). The OpenBSD and NetBSD code has
  not been compiled yet. Disk and process collectors are still open (part
  of #93).

- Added behavioural tests for the CPU and memory collectors (part of #137).

- The Linux CI build (GCC 11, `-O3 -Werror`) compiles again:
  `protocol_security_test` builds its CBOR payloads in a buffer sized up
  front instead of appending with `vector::insert`, which tripped a GCC 11
  `-Wstringop-overread` false positive.

### Changed

- Documentation: PostgreSQL is documented as an implemented backend selected
  with `DB_TYPE=postgres` / `POSTGRES_DSN` (build-time support required), the
  HA guide uses the real `TheWatcherServer.conf` KEY=VALUE format with its
  failover and single-writer caveats, and architecture, configuration, README
  and tracker match (#130).

- Documentation: the new-collector checklists point at the real files
  (`common/metrics.hpp` for the struct and CBOR, `server/api_json.hpp` for the
  JSON mapping), and the nonexistent `dashboard_tests/` directory and
  temperature collector references are gone (#133).

- Agent and server metric log lines no longer print a `temperatures=` count
  (#133).

- The server config save now uses the shared `common::write_private_file_atomic`
  helper (atomic, owner-only write) that the agent config also uses; the
  duplicated code in `server/config.cpp` is removed. No behaviour change (#149).

- The whole C++ tree is formatted with the root `.clang-format`, and CI
  fails any PR whose C++ is not (`clang-format` 22.1.5, pinned). The
  formatting commit is listed in `.git-blame-ignore-revs`. A new include
  category keeps `<windows.h>`/`<winsock2.h>` ahead of the Win32 headers
  that need them (#121). The CI job installs `clang-format` with
  `--only-binary :all:`, so no source-distribution setup script can run.
  The CI workflow limits `GITHUB_TOKEN` to `contents: read`.

- SonarCloud leaves test code out of duplication detection
  (`.sonarcloud.properties`); BDD scenarios repeat their setup on purpose.
  Test files are still analysed for bugs and vulnerabilities.

- CI runs for every pull request, not only those targeting `main`, so
  stacked PRs are built and tested too (#119).

- `.gitignore` covers local build directories (`build-*/`, `builddir-*/`),
  build archives (`*.zip`), nested review clones (`.codex-*/`) and
  `.serena/`. `plans/` is no longer ignored, matching the tracked plan
  history. `*.cmd`/`*.bat` are checked out with CRLF (#128).

- Version bumped to 0.9.0 in `meson.build`, `dashboard/package.json` and
  the Windows installer.

- Dashboard: `main.tsx` is split into `App.tsx`, `pages/`, `components/`,
  `hooks/` and `permissions.ts` (role helpers, now unit tested); inline
  styles moved into `styles.css`. No behaviour change (#117).

- Dashboard: removed the unused API helpers `deleteAlert` (identical to
  `archiveAlert`), `setAgentGroups`, `setAgentRunbook`, `setAgentInterval`,
  `setAgentProcessLimit`, `setAgentThresholds` and `fetchUptimeReport`, and
  the unused imports in `main.tsx` (#116).

- `docs/dashboard.md` now describes the UI as it behaves, including the
  Silences, Maintenance and Settings pages, the fixed maintenance reason and
  the first-group approval, and that the server does not serve the bundle
  (#135).

### Added

- Dashboard: ESLint (flat config, `typescript-eslint`, `react-hooks`) with
  `npm run lint`, and a `dashboard` CI job running
  `npm ci --ignore-scripts` (no package install scripts), lint, build, tests
  and `npm audit --omit=dev` (#120).

- Dashboard: the footer shows the dashboard version from `package.json`
  (#127).

## [0.8.0] - 2026-11-02

### Security

This release closes the critical and high-severity findings from the 0.7.6
security review. Several fixes change operator-visible behaviour — the
entries below call those out explicitly.

- Fixed an unauthenticated remote crash of the server: a multipart message
  on the enrollment socket left the REP state machine mid-request and the
  resulting EFSM exception killed the process. Multipart requests are now
  drained and answered with an error, every handler has a catch-all so a
  reply is always attempted, and enrollment receives are non-blocking so a
  malformed envelope can no longer wedge the data-plane thread (SEC-01).
- All ZMQ sockets now cap inbound message size (`ZMQ_MAXMSGSIZE` — 64 KiB
  enrollment, 4 MiB data plane) and bound the connection handshake
  (`ZMQ_HANDSHAKE_IVL`); the enrollment reply uses a send timeout
  (SEC-02).
- CBOR payloads are structurally pre-validated before decoding: nesting
  depth is capped and declared definite-container sizes must fit the
  remaining bytes, so a 9-byte payload can no longer demand a
  multi-gigabyte allocation or overflow the stack on free (SEC-03).
- The data-plane agent identity is now bound to the CURVE key: ZAP reports
  the agent_id each approved key belongs to, every frame's claimed
  `agent_id` must match it, command ACKs are accepted only from the agent
  a command was dispatched to, and config replies are routed to the actual
  peer identity (SEC-04, SEC-41).
- Enrollment validates all fields (agent_id charset and length, hostname
  and platform bounds), rate-limits per agent_id and per source address
  with pruned tracking maps, caps the pending-approval queue, sanitises
  control characters before logging, and supports an optional pre-shared
  `ENROLLMENT_TOKEN`. A pending record's public key is immutable — a
  different key no longer overwrites it before approval — and re-enrolling
  an approved agent no longer refreshes its `last_seen` (which could
  suppress dead-agent detection) (SEC-05, SEC-06).
- Metric rows, evaluation times, alert timestamps and retention pruning now
  run on the server's receive clock; an agent-supplied future timestamp can
  no longer delete other agents' history (SEC-07).
- **Behaviour change:** agent enrollment fails closed. A reply contradicting
  a configured server key is rejected, and an approved reply without a
  server key pin is a hard error unless the operator passes `--insecure`
  (or sets `ALLOW_INSECURE=1`). `--insecure` applies to that process only
  and is never written to the config file; `--install-service --insecure`
  forwards it to the Windows service command line. The data plane never
  silently connects without CURVE any more (SEC-08).
- The server still accepts the 4-element enrollment request sent by 0.7.x
  agents (no enrollment token), so existing agents keep enrolling after a
  server upgrade. When `ENROLLMENT_TOKEN` is set, those requests are
  rejected because the token is missing (SEC-05).
- A CURVE public key can belong to one agent only: enrollment refuses a key
  that another agent already holds, and approval refuses a key that is
  already bound to another approved agent (HTTP 409). Data-plane log lines
  sanitise the peer-supplied `agent_id` and command ACK text (SEC-04,
  SEC-05).
- **Behaviour change:** approval and revocation are enforced per frame on
  the data plane — rejected, deleted or still-pending agents' frames are
  dropped immediately instead of being honoured on existing sessions
  (SEC-09).
- **Behaviour change:** log monitoring is now restricted end to end. The
  server validates log monitor entries and only global admins may configure
  log paths; on the agent, log monitoring is disabled until the operator
  sets `LOG_ALLOWED_DIRS`, and reads are additionally capped (line length,
  bytes and matches per tick) and refuse anything but regular files inside
  the allowlist. Each file is opened once without following a final
  symlink and without blocking on FIFOs; all checks and reads use that
  descriptor, and the opened file's real location is re-checked against
  the allowlist where the OS reports it. Only newline-terminated lines are
  matched, so a line still being written is matched once it is complete.
  Operators may resubmit an agent's collector config with the existing log
  monitors unchanged; adding, changing or removing log monitors needs a
  global admin (SEC-10).
- Per-agent history, agent-scoped runbooks and view `agent_ids` now enforce
  group scoping like the rest of the per-agent API. Alerts attach only the
  alerting agent's own runbook or a generic one, never a runbook scoped to
  another agent (SEC-11).
- Login rate limiting now uses a fixed window that resets on expiry — the
  lockout re-arms instead of allowing unlimited guessing after the first
  15 minutes. The per-account lockout is keyed by client address and
  username, so one source can no longer lock an account for everyone; a
  per-source-address throttle covers all usernames, and an account-wide
  ceiling of 50 failures limits distributed guessing. New `TRUSTED_PROXIES`
  server setting: X-Forwarded-For / X-Real-IP are used for the client
  address only when the connection comes from a listed proxy (SEC-12).
- PostgreSQL deployments: `get_session` now filters disabled users, and
  `disable_user`/`delete_user` carry the same `built_in` guard as SQLite,
  so the bootstrap admin cannot be deleted and recreated with the public
  default password. Both backends now report affected rows and the API
  returns 404 for unknown or built-in ids instead of `{"ok":true}`
  (SEC-13, SEC-14).
- The server config is written atomically: a uniquely named owner-only
  temp file is written and renamed over the target (on Windows, replaced
  without deleting the old file first). Only directories that the save
  creates are restricted to the owner; existing directories are left
  unchanged. The load path warns when an existing config is group/world
  readable (SEC-15).
- Bumped cpp-httplib from 0.43.2 to 0.63.0, which upstream fixed several
  server advisories in (CRLF injection via header parsing, X-Forwarded-For
  crash under trusted proxy configs, negative chunk size DoS, trailer
  header CRLF injection) (SEC-44).
- **Behaviour change (Windows):** the installer no longer grants
  `Users:modify` on the config directory; it now resets the ACL to SYSTEM
  and Administrators only, removes the Users, Authenticated Users and
  Everyone grants left by older installers, resets existing files to
  inherit that ACL, and aborts the install if the ACL cannot be applied or
  verified. Existing installs keep the old ACL until the 0.8.0 installer is
  re-run (SEC-45).

### Fixed

- The data-plane ROUTER drops a message with fewer parts than
  `[identity][empty][payload]` instead of blocking on a receive for the
  missing part, which stalled enrollment, command dispatch and offline
  checks until the next message arrived.
- The API server binds its port before `start()` returns, so the first
  request after startup no longer races the listener. If the bind fails,
  server startup now fails instead of reporting a REST API that is not
  listening.

### Changed

- Bumped project version to 0.8.0.

## [0.7.6] - 2026-05-18

### Added
- Added `docs/01-progress-tracker.md` as the consolidated alpha, beta, and v1
  production release progress tracker with explicit Done and TODO sections.

## [0.7.5] - 2026-05-14

### Changed
- Added GitHub Actions job-summary download links for archived Linux,
  Windows, and FreeBSD build output artifacts.

## [0.7.4] - 2026-05-14

### Changed
- Raised first-party Meson builds to `warning_level=3` with `werror=true`
  while explicitly keeping third-party fallback dependencies outside that
  warnings-as-errors policy.

## [0.7.3] - 2026-05-14

### Changed
- Moved Pending Enrollments into the top of the Agents page and reordered the
  top navigation to Monitoring, Views, Alerts, Silences, Maintenance, Agents,
  Users, and Settings.
- Renamed dashboard user role presentation to account Type labels so account
  type is visually distinct from group membership.
- Tightened group-scoped API responses so group accounts only receive their
  assigned groups and group-owned views, maintenance windows, and silences.
- Alert rows now open the alerting agent's markdown runbook in a rendered
  modal instead of showing raw markdown or linking to legacy runbook URLs.
- The agent Configure modal now closes after a successful save, includes
  tooltips on every configurable field, and stacks Disk/Network enablement,
  threshold, and anomaly controls vertically.
- Moved the Agent Management Configure action between Commands and Delete.

## [0.7.2] - 2026-05-14

### Fixed
- Fixed Linux/BSD integration-test startup timing by waiting until the REST API
  accepts a session request before asserting the unauthenticated response.
- Normalized browser-origin checks to compare scheme, host, and effective
  default ports so HTTPS reverse-proxy requests are not rejected when one side
  omits `:443`, while HTTP origins on HTTPS API hosts remain blocked.
- Hardened webhook IPv6 literal filtering by parsing IPv6 addresses before
  rejecting loopback, unspecified, documentation, benchmark, multicast,
  link-local, unique-local, and IPv4-mapped restricted targets.
- Filtered Windows network collection to IP Helper adapters that correspond to
  `ipconfig` output instead of lower-layer NDIS, bridge, tunnel, scheduler, and
  filter devices.

## [0.7.1] - 2026-05-14

### Fixed
- Fixed pending enrollment Approve and Reject actions from dashboard origins
  that share the API host or loopback machine but use a different port. The API
  now emits credentialed CORS headers for those allowed origins while continuing
  to reject arbitrary cross-site unsafe requests.

## [0.7.0] - 2026-05-14

### Added
- Added `docs/threat-model.md` covering assets, trust boundaries, STRIDE-style
  threats, mitigations, and residual risks for the dashboard, API, agents,
  database, configuration files, and outbound webhooks.
- Added direct BDD coverage for webhook URL validation, oversized config input,
  and cross-origin authenticated browser write rejection.

### Changed
- Hardened REST API responses with baseline browser security headers and reject
  unsafe authenticated requests when `Origin` or `Referer` does not match
  `Host`.
- Replaced duplicated alert/report webhook URL parsing with a shared validator
  that rejects localhost, private, link-local, multicast, malformed authority,
  userinfo, invalid-port, and non-HTTP targets before making outbound requests.
- Bounded server and agent KEY=VALUE config parsing to reject files above 1 MiB
  or individual lines above 8 KiB before applying settings.

## [0.6.0] - 2026-05-13

### Added
- Added the six-role access model: `global_admin`, `global_operator`,
  `global_viewer`, `group_admin`, `group_operator`, and `group_viewer`.
  Global roles can see all agents, alerts, views, and users according to their
  write permissions; group roles are scoped to their assigned groups.
- Added group-scoped views. View create/edit now accepts `group_id`, and
  non-global users only see views owned by or assigned to their visible groups.
- Added per-agent heartbeat configuration to the dashboard Configure modal,
  API, persisted agent record, and `CONFIG_UPDATE` payload. Valid values are
  1 through 60 seconds, with a default of 5 seconds.
- Added per-agent markdown runbooks to the agent Configure modal and alert
  payloads so alerts can show host-specific response guidance.
- Added IP address display on Monitoring, Agents, and Pending Enrollment rows.
  The agent id remains visible on Agents and Pending Enrollment rows.
- Added Windows network collector support through IP Helper APIs.

### Changed
- Moved approved-agent group assignment into the agent Configure modal.
- Operators can configure maintenance windows for agents they can operate.
- Alerts, agents, and views are filtered by group membership for non-global
  users. Moving an agent between groups moves its alert visibility with it.
- User and group management now follows the new role model: global admins can
  manage users and groups, global/group operators have read-only user access,
  and group admins can create users only inside their own groups.
- Legacy global runbook create/delete endpoints now require `global_admin`
  because those runbooks are consumed globally by alert generation.
- Linux and BSD foreground agents now respond to `Ctrl+C` while waiting for
  enrollment retry loops.

### Removed
- Removed the agent temperature collector from the build and dashboard health
  model. Historical temperature metric fields remain in the wire schema for
  backward compatibility.

### Removed
- **Bazel/Bazelisk build system removed.** Meson + Ninja is now the sole
  supported build path on Windows, Linux, and BSD. Deleted `BUILD.bazel`,
  `MODULE.bazel(.lock)`, `WORKSPACE.bazel`, `.bazelrc`, `.bazelignore`,
  every per-package `BUILD.bazel`, `scripts/bazel.cmd`, `build.cmd`, the
  Bazel-only `patches/` and `third_party/` directories, and the Bazel
  documentation. `scripts/setup-build-env.ps1` no longer installs Bazelisk
  or writes `.bazelrc.user`; the Windows quick start now goes through
  `meson-build.cmd`, and binaries land in `builddir-release/{server,agent}/`
  instead of `bazel-bin/`.

## [0.5.0] - 2026-05-11

### Added
- **Runbook links** (Issue #11): a `RunbookRecord` maps `(indicator, status)`
  pairs to a URL and optional notes. A wildcard indicator `"*"` matches any
  indicator when no exact match exists. Runbooks are stored in a new `runbooks`
  table (SQLite and PostgreSQL). When an alert fires, `StatusEngine` looks up a
  matching runbook and embeds the URL in the `AlertRecord`; the URL is also
  included in the webhook payload. New API endpoints:
  - `GET /api/runbooks` — list all runbooks (viewer+)
  - `POST /api/runbooks` — create a runbook (`{indicator, status, url, notes}`; admin only)
  - `DELETE /api/runbooks/:id` — delete a runbook (admin only)
  The dashboard gains a **Runbooks** management tab (admin only) and alert rows
  link to the runbook URL when one is present.
- **PostgreSQL backend** (Issue #12): `PostgresStore` is a full implementation
  of the `Store` interface using libpq (the PostgreSQL C client library).
  Enabled at build time when `libpq` is found by Meson; the
  `HAVE_LIBPQ` preprocessor flag gates all PostgreSQL code. Activate by
  setting `db_type = "postgres"` and `postgres_dsn = "..."` in the server
  config. The schema uses `BIGSERIAL`, `BOOLEAN`, `DOUBLE PRECISION`, and
  `BYTEA` PostgreSQL types; BYTEA is stored as `\x`-prefixed hex strings in
  text mode. `make_store()` routes the connection automatically.
  A dedicated `store_postgres_test` test executable covers agent CRUD,
  metrics, alerts, runbooks, settings, sessions, maintenance windows, and
  silence rules against a live PostgreSQL database.
- **HA topology documentation** (`docs/ha-topology.md`): reference
  two-server active/standby setup with pgBouncer connection pooling and
  keepalived VRRP for virtual-IP failover.

## [0.4.1] - 2026-05-07

### Added
- **Anomaly detection** (Issue #6): when `multiplier > 0` is set in the
  collector config for CPU, memory, disk, or network, the status engine
  computes a rolling baseline mean from historical metrics and flags the
  indicator Yellow if the current sample exceeds `mean × multiplier`. A
  5-minute in-process cache avoids recomputing on every reading. Config is
  stored as two new CBOR fields (`cpu_anomaly`, `memory_anomaly`) on
  `CollectorConfig` and per-disk/network entries, with backward-compatible
  size checks so old agents receive old configs without errors. The
  dashboard collector-config editor exposes the multiplier and baseline
  window fields.
- **Scheduled fleet digest reports** (Issue #7): a report scheduler sends
  a JSON health digest to a configured webhook URL on a daily or weekly
  cadence (UTC hour, optional day-of-week). The digest includes agent
  totals, online/offline/maintenance counts, alert counts by severity, and
  the top-5 agents ranked by oldest unacknowledged alert.
  `GET/PUT /api/settings` gains `reports_enabled`, `reports_schedule`,
  `reports_hour`, `reports_day_of_week`, and `reports_webhook_url` fields.
  `POST /api/reports/send` triggers an immediate digest (admin only). The
  Settings page gains a Scheduled Reports section.
- **Stale metrics detection** (Issue #8): when `stale_after_seconds > 0`
  in the collector config, the status engine tracks the last observed value
  per agent/indicator; if it remains unchanged beyond the window (epsilon
  0.01) the indicator is raised to at least Yellow. The staleness clock
  resets automatically when the value next changes. Defaults to 0
  (disabled). Carried as CBOR element 12 in the 13-element
  `CollectorConfig` array with a backward-compatible decode guard.
- **Log file tailing and alerting** (Issue #9): agents can now watch log
  files with regex patterns and forward matched lines to the server as
  `LOG_MATCH` frames (new frame type `0x09`). `LogMonitorConfig`
  `{path, pattern, indicator_name, severity, enabled}` is added to
  `CollectorConfig` (CBOR element 13). `LogCollector` polls files each
  collection cycle, tracks file position and inode for rotation detection,
  and matches lines with `std::regex`. The server inserts matches into a
  `log_matches` table and raises an alert on the named indicator (silence
  rules respected). `GET /api/agents/:id/log-matches?limit=N` returns the
  match history. The dashboard gains a Log Watches config section and a Log
  Matches history card in the agent detail panel.
- **Custom dashboard views** (Issue #10): operators can create named views
  that show a chosen subset of agents. Views can be public (visible to all
  users) or private (owner only). `GET/POST /api/views` and
  `GET/PUT/DELETE /api/views/:id` manage views; the dashboard adds a Views
  tab with bookmarkable `#view-{id}` URLs so the monitoring panel can be
  filtered to a specific view.

### Fixed
- **LogCollector incremental tailing**: after `std::getline` exhausts a
  file it sets `eofbit`, causing the subsequent `tellg()` to return `-1`.
  The collector now calls `file.clear()` before `tellg()` and falls back to
  `st_size` if the position is still negative. Previously every incremental
  tick after the first silently re-read from offset `-1`, causing repeated
  duplicate matches.
- **Integration test enrollment re-check**: the agent lifecycle scenario
  re-sent a ZMQ enrollment request immediately after HTTP approval, which
  was blocked by the 10-second per-agent rate limiter. Replaced with an
  HTTP-API approval check; the subsequent CURVE handshake proves key
  exchange.

### Tests
- **BDD store coverage** (12 new scenarios, 62 new assertions): inclusive
  `get_metrics_in_window` boundaries, session expiry edge cases
  (`expires_at > now_ms`), agent deletion cascades, silence rule expiry at
  exact boundary, `approve_agent` clearing a rejected flag, and several
  other state-transition edge cases.
- **BDD status engine coverage** (9 new scenarios): `classify_percent`
  exact thresholds (80/90/95), direct green→red CPU jump, process-scope
  isolation, `process_readings=1` immediate red, maintenance exit
  behaviour, NaN→grey, anomaly firing and suppression (< 10 baseline
  samples), stale metric detection.
- **New test suite — LogCollector** (`agent_tests/log_collector_test.cpp`,
  11 scenarios / 29 assertions): empty config, missing file, empty file,
  pattern match/no-match, `take_matches` drain, incremental tailing,
  file-rotation detection, disabled config, invalid regex, stale-state
  pruning via `set_configs`.
- **Integration tests — API coverage** (6 new scenarios / 83 new
  assertions): user management (create/disable/enable/password change/
  delete), group management (create/list/validation), views CRUD with
  public/private visibility rules, alert listing and bulk operations,
  session and login API, enrollment rejection and per-agent config APIs
  (description, thresholds, uptime, log-matches, agent deletion).

## [0.4.0] - 2026-05-06

### Added
- **Alert silencing**: operators can create silence rules scoped to an agent
  and/or indicator with an expiry time; silenced transitions do not generate
  alerts.
- **Metrics retention**: configurable retention period (default 30 days) prunes
  old metric rows automatically; configurable via the settings API.
- **Status history viewer**: `GET /api/agents/:id/history` returns the
  per-indicator transition log; surfaced in the dashboard alongside each agent.
- **Bulk alert operations**: `POST /api/alerts/bulk-ack` and
  `POST /api/alerts/bulk-archive` let operators acknowledge or archive multiple
  alerts in a single request.
- **Maintenance windows**: scheduled maintenance windows (with optional wildcard
  agent matching) automatically put agents into maintenance mode and resume them
  when the window ends; manageable via the settings panel.

### Security
- Enrollment channel: public key is now locked after first approval — subsequent
  re-enrollments from the same agent ID cannot replace an approved key (prevents
  identity hijacking via the unauthenticated enrollment socket).
- Enrollment channel: per-agent-ID rate limit of one request per 10 seconds.
- Enrollment channel: z85 public key format validated (exactly 40 chars, z85
  alphabet) before storage; malformed keys are rejected.
- Login endpoint: rate-limited to 5 failures per username; account locked for
  15 minutes on breach, with `HTTP 429` + `Retry-After: 900` response.
- Command IDs: replaced truncated 32-bit millisecond timestamps with
  8-byte cryptographically random hex values (via libsodium) to eliminate
  collision risk.
- Command dispatch: `command_type` validated against the known `CommandType`
  enum; `args` payload capped at 4096 bytes.
- Dispatched command map: entries are evicted after a 5-minute TTL to prevent
  unbounded memory growth when agents drop without ACKing.
- Webhook SSRF: loopback (`127.x`, `::1`, `localhost`), RFC-1918 (`10.x`,
  `172.16–31.x`, `192.168.x`), and link-local (`169.254.x`) hosts are blocked
  in the webhook URL validator.
- Session cookie: `Secure` flag added to both login and logout `Set-Cookie`
  headers.
- Input length caps on all user-supplied string fields stored to the database
  (username ≤ 64, password ≤ 256, note/description ≤ 4096, reason ≤ 1024,
  group name 1–64); over-length inputs return `HTTP 400`.
- Metrics history `limit` query parameter capped server-side at 1000.
- `column_exists()` validates table/column identifiers against `[a-z_]` before
  SQL string concatenation.
- Agent config file (`TheWatcherAgent.conf`) permissions set to `0600` on POSIX
  after every write, protecting the embedded CURVE secret key.
- All mutating API endpoints check `Content-Type: application/json`; requests
  with a mismatched type return `HTTP 415`.
- `gethostname()` / `GetComputerNameA()` return values checked; falls back to
  `"unknown"` on failure.
- Login form no longer pre-fills the default admin username.
- Added code comments documenting the ZAP NULL-mechanism allowance rationale
  and the plain-HTTP deployment requirement for the REST API.

## [0.3.3] - 2026-05-03

### Changed
- `meson-build.cmd` now configures, builds, and tests the static Meson release
  build in `builddir-release`.
- Ignored the generated release Meson build directory for Git and Bazel package
  discovery.

## [0.3.2] - 2026-05-03

### Changed
- Meson now builds libzmq and libsodium as local static subprojects from
  source archives. The Meson build no longer requires vcpkg, pkg-config, or
  system ZeroMQ/libsodium packages.
- Updated the Meson helper script to configure static local dependency builds
  and reconfigure an existing build directory without vcpkg assumptions.
- Kept Bazel aligned with the same static ZeroMQ/libsodium model by preserving
  archive-backed libzmq, libsodium, and cppzmq wrappers for Windows, Linux, and
  BSD builds.

### Fixed
- Patched libzmq's sodium detection for parent-supplied libsodium include and
  library paths so Meson and Bazel can both build CURVE-enabled static ZeroMQ
  without external package manager metadata.
- Ignored generated Meson build and subproject extraction directories from
  Bazel package discovery so local Meson smoke builds do not break
  `bazel test //...`.

## [0.3.1] - 2026-05-03

### Changed
- Kept ZeroMQ on the static Bazel path and removed vcpkg project hooks from the
  Windows/Meson helper flow. `build.cmd` now relies on the archive-backed static
  `libzmq` build with libsodium/CURVE support.
- `common/crypto.hpp` now owns Z85 encode/decode for Curve25519 keys instead of
  calling ZeroMQ's C helper functions. Config/protocol-only targets can link
  shared crypto code without forcing a ZeroMQ build.

### Added
- Added BDD coverage for the local Z85 encode/decode path and invalid key
  rejection.

## [0.3.0] - 2026-05-03

### Changed
- Replaced MessagePack with libcbor 0.13.0 for every ZeroMQ wire frame
  (Frame, EnrollRequest, EnrollResponse, CommandMessage, AckMessage,
  SetIntervalArgs, SetProcessLimitArgs, ConfigUpdate, SystemMetrics,
  CollectorConfig). The agent and server now exchange CBOR exclusively;
  the `msgpack-cxx` dependency is gone.
- Replaced JSON config files with KEY=VALUE format. Agent config moved from
  `agent.json` to `TheWatcherAgent.conf`; server config from `server.json`
  to `TheWatcherServer.conf`. Comments use `#`. The legacy JSON load path
  in the agent has been removed; existing 0.2.x JSON configs must be
  re-generated by deleting the old file and letting the agent recreate it.
- SQLite metrics column changed from `metrics_json TEXT` to
  `metrics_cbor BLOB`. The server stores the original CBOR payload from
  the agent verbatim; the REST API decodes CBOR → SystemMetrics → JSON
  for the dashboard so the API shape is unchanged. Existing 0.2.x
  databases auto-migrate by dropping and recreating the metrics table on
  first start (historical metrics are lost; agents will repopulate).
- Wire `to_cbor`/`from_cbor` are now templates with `template<>`
  specialisations (matching the `from_cbor` pattern that already worked).
  This removes a two-phase qualified-name-lookup gotcha that the previous
  overload set hit when called via `pack<T>()`.
- libcbor's `cbor_get_uint64()` reads 8 raw bytes regardless of the stored
  width; we wrap it in a width-aware `cbor_uint_value()` helper. Without
  this, decoding any small uint8/16/32 returned garbage adjacent memory.

### Added
- Meson build system added side-by-side with Bazel. Top-level `meson.build`,
  per-component `meson.build` files (common, agent, agent/collectors,
  server, common_tests, agent_tests, server_tests, integration_tests).
  Subprojects: catch2, sqlite3, nlohmann_json, cpp-httplib, libcbor,
  cppzmq, libzmq, and libsodium. See docs/build-environment.md.
- New `server/api_json.hpp` provides nlohmann adapters for the metric
  structs so the REST API can keep emitting JSON without dragging
  nlohmann into `common/`.

### Fixed
- libcbor Bazel BUILD now lists every C source the library depends on (the
  previous list was missing `internal/builder_callbacks.c`,
  `internal/encoders.c`, `internal/loaders.c`, `internal/memory_utils.c`,
  `internal/stack.c`, `internal/unicode.c`).
- `third_party/libcbor/generated/cbor/configuration.h` now defines
  `CBOR_MAX_STACK_SIZE` (was missing; broke compilation of `internal/stack.c`).
- Windows include order across collectors and agent/server config files —
  `<windows.h>` must precede `<sysinfoapi.h>`, `<shlobj.h>`, `<psapi.h>`,
  `<sddl.h>`, `<tlhelp32.h>` to set up the architecture macros that
  `<winnt.h>` depends on.
- `to_cbor_vector` / `config_to_cbor_vector` template definitions reordered
  to come AFTER the per-struct `to_cbor` specialisations they dispatch to.

### Removed
- `nlohmann/json.hpp` is no longer included by `common/metrics.hpp`,
  `agent/config.hpp`, `agent/config.cpp`, `server/config.hpp`,
  `server/config.cpp`, or `server/server.cpp`. nlohmann remains in
  `common/collector_config.hpp` (REST round-trip) and `server/api*` (REST
  output) only.

## [0.2.29] - 2026-05-01

### Added
- Added persisted per-agent collector configuration for absolute CPU/memory
  thresholds, per-fixed-disk thresholds, per-interface network Mbps thresholds,
  process watches, and per-collector consecutive-reading counts.
- Added an Agents Configure modal that replaces inline threshold controls and
  sends the full collector config to the server.

### Changed
- Status evaluation now uses absolute collector thresholds instead of
  percentage-of-average settings.
- Process monitoring now checks exact executable names and expected counts,
  escalating missing processes across consecutive failed readings.

## [0.2.28] - 2026-05-01

### Changed
- Changed Monitoring alert notifications to render each alert as a separate
  severity-themed item using the known hostname with the agent id as secondary
  text.

### Fixed
- Fixed the Monitoring table heading so it no longer floats over row values
  when alert notifications are visible.

## [0.2.27] - 2026-05-01

### Added
- Added per-agent CPU, memory, disk, and network warning/degraded/critical
  percentage thresholds with API and Agent Management controls.
- Added hostname-plus-agent-id alert display so Alerts matches the Monitoring,
  Agent Management, and Pending Enrollment identity presentation.

### Changed
- Status evaluation now uses per-agent threshold overrides before falling back
  to global threshold settings, while retaining the absolute 70/85/95 caps.

## [0.2.26] - 2026-05-01

### Added
- Added the server CURVE public key and a pinned BLAKE2b-256 fingerprint to
  approved enrollment responses.
- Added agent-side server key pinning so agents persist the approved server key
  fingerprint and reject later enrollment approvals from a different server key.

### Changed
- Agents can now learn the server public key during approval, removing the need
  to pre-populate `SERVER_PUBLIC_KEY` for normal first enrollment.

## [0.2.25] - 2026-05-01

### Added
- Reintroduced the dashboard heartbeat indicator as the final Monitoring dot.
- Added agent metric collection summaries, outgoing frame send diagnostics, and
  server-side inbound metric/heartbeat receive summaries.

### Changed
- Renamed the dashboard Overview page to Monitoring in the operator UI and
  documentation.

## [0.2.24] - 2026-05-01

### Changed
- Changed SingleLog file flushing so trace, debug, and info entries flush every
  100 file log lines while notice, warning, error, and critical entries flush
  immediately.

## [0.2.23] - 2026-05-01

### Added
- Added grouped Overview rendering so approved agents are listed under their
  assigned group names, with an Overview group filter and an Ungrouped section.
- Added collector-level trace/debug logging for CPU, memory, disk, network,
  process, and temperature collection updates.
- Added BDD coverage for Overview grouping/filtering and live SingleLog file
  flushing.

### Changed
- SingleLog now periodically flushes file output so agent log files show
  INFO/DEBUG/TRACE records while the agent is still running.

## [0.2.22] - 2026-05-01

### Fixed
- Fixed an API route lifetime bug where callbacks captured stack-local helper
  lambdas from route setup, causing the server-agent integration test to crash
  with SIGSEGV on authenticated routes after login.

## [0.2.21] - 2026-05-01

### Changed
- Raised Bazel C++ compiler warnings to the highest configured warning level:
  `-Wall -Wextra -Wpedantic` for Linux, macOS, and BSD builds and `/Wall` for
  MSVC.

## [0.2.20] - 2026-05-01

### Fixed
- Updated the server-agent integration test to authenticate through
  `/api/login`, persist the returned session cookie, and query pending
  enrollments through `/api/pending-enrollments`.
- Removed the workspace root `tmp` directory created during local server
  debugging because it collides with a `rules_foreign_cc` generated file named
  `tmp` during Windows Bazel builds.

### Documentation
- Documented the Windows Bazel failure mode caused by a root-level `tmp`
  directory.

## [0.2.19] - 2026-05-01

### Added
- Added persistent operations schema for groups, users, sessions, agent-group
  membership, status history, alerts, and server settings.
- Added SQLite-backed login with the default admin account
  `thewatcher` / `look_at_me`, libsodium password hashing, and HTTP-only
  session cookies.
- Added approved-agent and pending-enrollment API separation, admin approval
  with group assignment, and RBAC gates for viewer/operator/admin actions.
- Added status transition evaluation with five-minute-average thresholds,
  worsening-only alert generation, alert acknowledgement, alert soft delete,
  and maintenance alert clearing.
- Added dashboard login, pending enrollments, alerts, users/groups, status,
  alert dot, no-data grey, amber degraded, and maintenance blue workflows.
- Added an Inno Setup Windows EXE installer script for installing server and
  agent binaries under `C:\Program Files\TheWatcher`.
- Added BDD coverage for operations persistence and status/alert transitions.

### Changed
- Split Bazel persistence/status tests away from the full server library so
  store and status engine tests do not pull the ZeroMQ build path.

## [0.2.18] - 2026-05-01

### Fixed
- Resolved relative server SQLite `db_path` values beside the active server
  config file so enrolled agents persist across restarts launched from
  different working directories.

### Added
- Added a dev-task-planner implementation plan for alert history, pending
  enrollments, RBAC, authentication, dashboard workflow changes, and Windows
  EXE installers.
- Added BDD coverage for server config database path resolution.

## [0.2.17] - 2026-05-01

### Changed
- Converted project logging call sites to use `SingleLog.hpp` `LOG_` and
  `LOGF_` macros instead of direct logging function calls.
- Configured `SingleLog` directly from each binary entry point instead of using
  a project wrapper.

### Added
- Added detailed debug and trace logging around server startup, enrollment,
  API agent actions, command dispatch, ZAP decisions, SQLite store mutations,
  agent enrollment, config loading, and service control paths.

## [0.2.16] - 2026-05-01

### Added
- Added component prerequisite requirements to the installation documentation.
- Added nginx and Apache httpd examples for publishing the dashboard on Linux
  and BSD, including production static hosting and development-only Vite
  reverse proxy setups.

## [0.2.15] - 2026-05-01

### Added
- Added complete operator documentation for installation, configuration,
  running, service operation, logging, and dashboard use.
- Added architecture and development documentation covering every major
  component and the end-to-end workflow for adding collectors.

### Changed
- Reworked the README into a documentation index and quick-start guide.
- Expanded existing build, dashboard, logging, service, and collector docs to
  match the current server and agent behavior.

## [0.2.14] - 2026-05-01

### Added
- Added `TheWatcherAgent.conf` support with `THEWATCHER_SERVER=<host>` for
  deriving agent data and enrollment endpoints.
- Added agent-originated config refresh requests after metrics submissions.
- Added server-side offline detection using configurable
  `offline_after_seconds`.

### Changed
- Persisted per-agent collection interval and process limit settings so config
  refresh responses can return current server-side settings.

## [0.2.13] - 2026-05-01

### Added
- Added a persisted maintenance state for agents so pause and resume
  acknowledgements are reflected in the dashboard.
- Added a row-level Resume action for agents that are already in maintenance.

### Changed
- Hid approve and reject controls once enrollment has been decided, leaving
  deletion as the way to start enrollment again.

### Fixed
- Fixed the agent management table header and row layout so the heading bar no
  longer overlaps the row content.

## [0.2.12] - 2026-05-01

### Added
- Added an end-to-end server-agent integration test that exercises enrollment,
  API approval, CURVE connection, real collector metrics, API-visible server
  storage, disconnect, and shutdown.
- Added server-observed agent connection state to `/api/agents`.

### Fixed
- Sent the agent disconnect ACK immediately before stopping the agent IO loop so
  the server can record the disconnect.

## [0.2.11] - 2026-05-01

### Added
- Added dashboard agent management for approving, rejecting, configuring, and
  deleting enrolled agents.
- Added persistent rejected enrollment state so rejected agents receive an
  enrollment rejection instead of remaining pending.
- Added dashboard API helpers and tests for agent management actions.

### Fixed
- Corrected pending enrollment responses so unapproved agents keep polling
  instead of treating a pending response as approved.

### Changed
- Renamed Bazel executable targets to `//server:TheWatcherServer` and
  `//agent:TheWatcherAgent`.

## [0.2.10] - 2026-04-30

### Fixed
- Enabled ZeroMQ CURVE support in the Windows libzmq build by patching sodium
  detection for Bazel-provided libsodium.
- Rebuilt the documented `//server:server` target as `server.exe` so the
  command-line server path is no longer stale.
- Added foreground startup signaling so server worker-thread failures are
  reported before printing the running message.

## [0.2.9] - 2026-04-30

### Added
- Added a common `SingleLog` wrapper and wired server, agent, API, ZAP, and
  Windows service runtime diagnostics through it.
- Added logging documentation covering default log locations, levels, and
  service-mode behavior.

## [0.2.8] - 2026-04-30

### Added
- Added the React, TypeScript, and Vite dashboard implementation using the
  supplied dark infrastructure table sample as the visual direction.
- Added dashboard health mapping, summary counts, expandable detail rows, API
  polling, and Vitest coverage for status behavior.
- Added shared Windows service helpers and wired server/agent flags for
  `--service`, `--install-service`, `--uninstall-service`, and
  `--service-name`.
- Added dashboard and service installation documentation.

### Changed
- Foreground mode remains the default for server and agent binaries.

## [0.2.7] - 2026-04-30

### Fixed
- Added the workspace-local `bazel-help-root` verification output directory to
  `.bazelignore` so `bazel test //...` does not scan generated Bazel install
  files as source packages.
- Documented the local output-root troubleshooting case.

## [0.2.6] - 2026-04-30

### Added
- Added `scripts/bazel.cmd` as the supported Windows Bazel launcher so
  `BAZEL_SH` is set before the Bazel server chooses its shell executable.

### Changed
- The setup script now persists `BAZEL_SH` in the user environment.
- Updated build documentation to use `scripts/bazel.cmd` for Windows builds.

## [0.2.5] - 2026-04-30

### Added
- Added `scripts/setup-build-env.cmd` as an execution-policy-safe launcher for
  the PowerShell build environment setup script.

### Changed
- Updated setup documentation to use the `.cmd` wrapper by default.

## [0.2.4] - 2026-04-30

### Fixed
- Added Git Bash `BAZEL_SH` and `PATH` settings to Bazel host action
  environments so `rules_foreign_cc` exec-tool builds do not fall back to the
  WSL `bash.exe` launcher.
- Updated the build environment script to write the host action settings and
  restart the Bazel server after changing `.bazelrc.user`.

## [0.2.3] - 2026-04-30

### Added
- Added `scripts/setup-build-env.ps1` to install/check Windows build tools,
  configure Bazel's Git Bash environment, and optionally provision WSL Linux
  build dependencies with Bazelisk.
- Added build environment documentation covering requirements, setup, build
  steps, WSL verification, and troubleshooting.

### Fixed
- Ensured Bazel Windows actions prefer Git Bash before the WSL `bash.exe`
  launcher in `PATH`.
- Changed the Windows libsodium version-header genrule to use `cmd.exe` instead
  of Bash so it does not fail when WSL has no installed distro.

## [0.2.2] - 2026-04-30

### Changed
- Moved straightforward third-party dependencies to Bzlmod registry modules:
  Catch2, cpp-httplib, and SQLite.
- Updated `bazel_skylib` to the selected registry version used by transitive
  dependencies.
- Updated Catch2 tests to use the BCR module's `catch2_main` target and modular
  Catch2 v3 headers.

### Fixed
- Added a Bazel 9 compatibility patch for the BCR cpp-httplib module's
  `cc_library` load.

## [0.2.1] - 2026-04-30

### Fixed
- Added Bazel 9 / Windows build fixes for `rules_foreign_cc`, Git Bash shell
  selection, and libsodium's in-place autotools configuration.
- Added a native Windows libsodium Bazel target and corrected libzmq's Windows
  static-library output name.
- Configured msgpack-cxx to use bundled predef headers instead of requiring
  Boost for endian detection.
- Included the protocol helpers in `server/api.cpp` and fixed command argument
  packing to use the declared `proto::pack` helper.
- Fixed `get_os_version()` so the Windows path does not instantiate POSIX
  `utsname`, and added BDD coverage for a non-empty OS version string.
- Defined `ZMQ_STATIC` and Windows socket link libraries in the cppzmq Bazel
  wrapper so tests link against the static libzmq build.
- Replaced Unix-style Windows `-l...` link options with MSVC `*.lib` names and
  linked `shell32.lib` from `agent_lib` for the agent config path helper.
- Linked `shell32.lib` from `server_lib` for the server config path helper.
- Aligned the agent collector contract around `Collector::name()` and
  `Collector::update(SystemMetrics&)`.
- Removed stale `collect()` / `getRates()` collector declarations and
  placeholder collector namespaces that did not match `agent/agent.cpp`.
- Updated CPU, disk, and network collectors to populate `SystemMetrics`
  directly instead of returning ad-hoc metric maps.
- Hardened process collector state tracking by adding the missing internal
  `cpu_percent` field used for top-process sorting.
- Updated `agent/agent.cpp` to use `std::make_unique` for collector ownership
  and safe `dynamic_cast` checks before changing process collector limits.

### Added
- BDD-style collector contract test covering polymorphic `name()` and
  `update(SystemMetrics&)` behavior.
- Collector contract documentation in `docs/collector-contract.md`.
- Bazel build notes in `docs/bazel-build.md`.

## [0.2.0] - 2026-04-29

### Added
- `server/server.hpp` / `server/server.cpp` — main `Server` class orchestrating
  the ZMQ ROUTER socket (metrics/commands data plane), enrollment REP socket,
  ZAP auth handler, REST API, and SQLite storage backend.
- `server/main.cpp` — server entry point with signal handling (`SIGINT`/`SIGTERM`),
  config loading, `--genkey` helper, and background thread management.
- `server/BUILD.bazel` — Bazel build rules; splits server into a `cc_library`
  (`server_lib`) and a `cc_binary` (`server`) so tests can link the library.
- `common_tests/protocol_test.cpp` — BDD-style tests for Frame round-trip
  encoding, EnrollRequest/Response payloads, CommandMessage, SystemMetrics
  nested serialization, and FrameType enum stability.
- `server_tests/store_test.cpp` — BDD-style tests covering all SQLite store
  operations: agent CRUD, upsert idempotency, approval, deletion, metrics
  insertion, limit queries, and `latest_metrics` per-agent aggregation.
- `server_tests/zap_handler_test.cpp` — BDD-style tests for ZAP key-set
  management: add, remove, duplicate add, harmless remove-of-absent key.
- Googletest `1.14.0` added to `MODULE.bazel` for test infrastructure.

### Fixed
- `server/api.cpp` — all four `CommandMessage::command_id` assignments were
  incorrectly casting `uint32_t` to `std::string`; replaced with
  `std::to_string(...)`.

## [0.1.0] - 2026-04-28

### Added
- Initial implementation by prior LLM pass:
  - `common/` — `metrics.hpp`, `protocol.hpp`, `commands.hpp`, `crypto.hpp`
  - `agent/` — `Agent` class with three `std::jthread` loops (IO, collection,
    heartbeat), six platform-aware metric collectors (CPU, memory, disk,
    network, process, temperature), config persistence, and enrollment client.
  - `server/` (partial) — REST API (`api.hpp/cpp`), SQLite store
    (`store_sqlite.hpp/cpp`), ZAP handler (`zap_handler.hpp/cpp`), server
    config (`config.hpp/cpp`), abstract `Store` interface (`store.hpp`).
  - Bazel build system: `MODULE.bazel`, `.bazelrc`, third-party BUILD stubs
    for libzmq, libsodium, cppzmq, msgpack-cxx, cpp-httplib, sqlite3.
