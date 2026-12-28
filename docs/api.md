# REST API Reference

The server's REST API is implemented in `server-rs/src/api/` and consumed by
the dashboard. Input limits live in `server-rs/src/validation.rs`. This page lists
every route, the level it needs, what it accepts and returns, and the errors it
can answer with. Who may call what, and why, is in
[API authorization policy](authorization.md).

## Conventions

### Authentication

`POST /api/login` sets an `HttpOnly` cookie named `tw_session` (8 hour
lifetime). Every route except these needs that cookie and answers `401` without
it: `POST /api/login`, `POST /api/logout` (it succeeds without a cookie and
clears it) and `OPTIONS` preflight requests. Unsafe methods (`POST`, `PUT`,
`DELETE`) on every route, login and logout included, are rejected with `403`
when an `Origin` or `Referer` header names a different origin than the API
(loopback dashboards on another port are allowed). On login this stops another
site from signing a visitor's browser in to an account of its choosing; a
refused login sets no cookie. The cookie is found by its exact name, so a
cookie such as `x_tw_session` is not taken for it.

Two passwords are meant only for the first sign-in and open no session: the one
generated for the built-in `thewatcher` account when its database was created,
while that account still has it
([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)),
and the published default `look_at_me` that an older release's database gave
it, whichever account has that one (the same ADR). A login with either is
answered `403` with `"password_change_required": true` and sets no cookie, and
so is a password an admin set with `PUT /api/users/:id/password` for someone
else's account, until its user replaces it.
Sending the same login again with `new_password` replaces the password, ends
the account's other sessions and signs in. Any login may carry `new_password`
to change the password as it signs in. The same applies to a new tenant's first
admin, whose password `POST /api/tenants` generated, until it is changed.

A new password, wherever it is chosen (`new_password`, `POST /api/users` and
`PUT /api/users/:id/password`), must have at least 15 characters (counted as
characters, not bytes), must not be `look_at_me`, and must not be the password
it replaces. Otherwise the answer is `400` with the reason, such as `password
must be at least 15 characters` or `new_password must differ from the current
password`, and nothing changes. Passwords set before this rule still sign in.

### Levels and tenants

Every user belongs to one tenant and acts inside it: lists hold the tenant's
records only, and a route that names another tenant's record answers `403`.
A user's level is the highest of their groups; each tenant has the three
groups `viewer`, `operator` and `admin`.

| Level needed | Who passes |
| --- | --- |
| viewer | any signed-in user |
| operator | a member of the tenant's `operator` or `admin` group |
| admin | a member of the tenant's `admin` group |
| global operator | an operator or admin of the global tenant, acting in it |
| global admin | an admin of the global tenant, acting in it |

For routes marked "agent access", the agent must be one of the caller's
tenant: `404` for an unknown agent, then `403` for another tenant's.

A user of the global tenant works in another tenant by naming it in the
`X-TheWatcher-Tenant` header, which holds the tenant's id
([ADR-0018](adr/0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)).
The request then acts in that tenant at the user's own level: "the tenant"
and "the caller's tenant" on this page mean the tenant named. A request
without the header acts in the user's own tenant, and so does one that names
it. The session does not keep the choice: every request names its tenant.

- A value that is not a tenant id (digits only, above zero) is `400`.
- A user outside the global tenant who names another tenant gets `403`
  whether or not it exists.
- A global user who names a tenant that does not exist gets `404`. A suspended
  tenant may be named, so its agents can be deleted before the tenant is.
- Your own account stays yours: `GET /api/session` and
  `PUT /api/users/:id/password` for your own id do not read the header, so
  they answer as without it whatever it holds, a malformed value or another
  tenant included.
- `GET /api/tenants` answers whichever tenant is named: every tenant for a
  user of the global tenant, their own for anyone else.
- Routes for "global operator" or "global admin" answer only in the global
  tenant: a global user naming another tenant gets what that tenant's users
  get, `403`.
- Changes made in another tenant are audited with ` tenant=<id>` at the end of
  the line (see [logging](logging.md)).

A request to a route that needs a session may also name, in
`X-TheWatcher-Session`, the session it was made under: the `session_id` of
`GET /api/session`, 32 lowercase hex digits that change with every sign-in,
even of the same user, and are not secret (the token cannot be had from them).
The dashboard sends it with every such request, because the session cookie is
shared by all its tabs and another tab may have signed out or in since the
page showed who is signed in. A request whose cookie holds another session is
refused with `412`, and nothing is done; a value that is not a session id is
`400`. A request without the header is not
checked. `POST /api/login` and `POST /api/logout` do not check it: they
sign in, or end whatever session the cookie holds. The dashboard does not send
it to them, nor to `GET /api/session`, whose answer is who is signed in now.

A loopback dashboard on another port may send the headers: the preflight
answer allows `Content-Type, X-TheWatcher-Tenant, X-TheWatcher-Session`.

### Requests and responses

- Request bodies are JSON. Every route that parses a JSON body answers `415` when
  a `Content-Type` header is present but is not `application/json`, or when
  there is more than one `Content-Type` header (a missing header, or a single
  one with an empty value, is tolerated).
  A route that takes no body, such as acknowledging an alert, also accepts an
  empty one.
- Text the server stores (agent ids, logins, view names, reasons,
  notes, descriptions, indicators, runbook URLs and markdown) must not contain a
  NUL character (`\u0000`): `400` with `<field> must not contain NUL characters`.
  Passwords may; they are only hashed. A path whose id or name decodes to text
  with a NUL character (`%00`) matches no route: `404` with no body.
- A request that changes several things changes all of them or none: a
  `PUT /api/settings` (and `PUT /api/control/settings`) with one invalid field stores none of the others, and a
  user is created together with their first group or not at all.
- A number that must be an integer (`interval_seconds`, `limit`, the collector
  config intervals, the `settings` fields, `until_ms`, `start_ms`, `end_ms`, each
  `args` byte) must be a JSON integer. `2.5`, a string, `true` or `null` is `400`;
  nothing is truncated, so `until_ms: 0.5` cannot become the `0` "until resumed"
  value.
- Success responses are JSON: `{"ok": true}`, the created id, or the resource.
- The HTTP layer limits what a client can send: 5 seconds to read a request
  head or a body chunk, to write a response and to keep an idle connection
  open; 100 requests per connection; a request line over 8192 bytes is `414`;
  a header line over 8192 bytes or more than 100 headers is `400` and closes
  the connection; a body over 1 MiB is `413`, and one that has not arrived
  whole within 30 seconds is `408`. A request head too large for
  any of these limits to apply (more than 200 headers, or more than about
  800 KiB in all) is refused with `431` before it is read further. Error
  responses close the connection, and no `Server` header is sent. The server
  serves as many connections at once as it has worker threads
  (`4 * max(8, cores - 1)`); a connection beyond that waits until one closes.
- Ids in a path (`:id` for alerts, windows, silences, runbooks, views, users)
  are positive decimal integers. Agent ids are opaque strings.

### Errors

Every failure uses one shape: `{"error": "<message>"}` with one of:

| Status | Meaning |
| --- | --- |
| 400 | Malformed or out-of-range input: a non-numeric id, an invalid JSON body, a missing field, a value over its limit. |
| 401 | No valid session, or wrong credentials. |
| 403 | Signed in but not allowed (level too low, a record of another tenant, cross-origin request). |
| 404 | The id in the path, or the agent or user id named in the body, does not exist. |
| 409 | The request conflicts with existing data (a login already taken in any tenant, a tenant name already taken, public key already bound to another agent) or a rule (the tenant's last admin, a user's only group, the built-in admin, the global tenant, a tenant deleted while active or with agents, an agent of a suspended tenant approved). A login that two requests create at the same moment is also 409: the database constraint decides, not a prior lookup. |
| 415 | `Content-Type` is not JSON: its media type (the part before any `;`, ignoring surrounding spaces and case) is not exactly `application/json`, or the request has more than one `Content-Type` header. `application/json; charset=utf-8` is accepted; `application/jsonp`, `application/json-patch+json` and `text/plain` are not. |
| 429 | Login throttled. |
| 500 | Server fault, such as a database error. The message is always `internal error`; the cause is in the server log. Input the client got wrong is never a 500, and a database failure is never reported as a 400. |

Validation failures are always `400` (the API does not use `422`). An id that
does not exist is `404` for every caller; one that exists in another tenant is
`403`, so a caller can tell that the id is taken somewhere
([threat model](threat-model.md)).

### Limits

| Value | Limit |
| --- | --- |
| Agent id | 128 bytes |
| Logins | 254 bytes, an email address (one `@` with text on both sides, no spaces or control characters), except the built-in `thewatcher` |
| View names | 64 bytes |
| Indicators (silence, runbook) | 256 bytes |
| Password | 256 bytes |
| Reasons (maintenance, silence) | 1024 bytes |
| Notes, descriptions, runbook notes | 4096 bytes (an alert acknowledgement note is cut to 4096 bytes on a UTF-8 boundary instead of rejected) |
| URLs (runbook, webhooks) | 2048 bytes |
| Agent runbook markdown | 65536 bytes |
| `alert_ids`, view `agent_ids` | 1000 entries |
| Disks, networks, processes, logs in a collector config | 64 entries each |
| `*_readings` in a collector config | 1 to 1000 |
| Collection interval, `interval_seconds` | 1 to 3600 seconds |
| `heartbeat_interval` | 1 to 60 seconds |
| `process_limit`, `limit` of `set_process_limit` | 1 to 1000 |
| Timestamps (`until_ms`, `start_ms`, `end_ms`) | 1 to 4102444800000 (year 2100) |

### Paging and query values

Query integers must be plain decimal numbers. A malformed value, zero or a
negative `limit` is `400`; a `limit` above the route's maximum, however large, is
clamped to the maximum. `offset` is separate: `0` is valid and is the first page,
and it has no upper bound other than the integer range.

| Route | Parameter | Default | Maximum |
| --- | --- | --- | --- |
| `GET /api/alerts`, `GET /api/alerts/unacknowledged` | `limit` | 1000 | 1000 |
| `GET /api/alerts`, `GET /api/alerts/unacknowledged` | `offset` | 0 | none (0 or more) |
| `GET /api/alerts`, `GET /api/alerts/unacknowledged` | `before_created_at` and `before_alert_id` | none | see below |
| `GET /api/metrics/:id` | `limit` | 100 | 1000 |
| `GET /api/metrics/:id/series` | `points` | 300 | 1000 |
| `GET /api/agents/:id/history` | `limit` | 100 | 200 |
| `GET /api/agents/:id/log-matches` | `limit` | 200 | 1000 |
| `GET /api/uptime/:id` | `days` | 7 | 90 |

Alerts are newest first (`created_at`, then `alert_id`, both descending).
Filtering by the caller's tenant, `limit`, `offset` and the cursor run inside
the database, so a request costs one query however many alerts exist.

To read a list longer than one page, pass the cursor
`before_created_at=<ms>&before_alert_id=<id>` taken from the last alert of the
previous page. The response holds only alerts strictly after that point in the
list order. Give both parameters or neither, each as a plain decimal:
`before_created_at` is 0 or more and fits a 64-bit integer, `before_alert_id` is
greater than 0. Only one of the two, a malformed value, or a cursor together with
`offset` is `400`. `offset` paging can repeat or skip alerts when alerts arrive,
are acknowledged or are archived between two requests; the cursor cannot. The
dashboard pages with the cursor.

## Session

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `POST /api/login` | none | `{login, password, new_password?}` | `200 {session_id, user_id, login, level, tenant_id, global}` and the session cookie; the login is found without regard to capitals, and the throttle counts by its lower-cased form; with `new_password`, the password is replaced and the account's other sessions end, in the same transaction. `400` bad body, over-long credentials, or a `new_password` that is not a [new password](#authentication) (fewer than 15 characters, over 256 bytes, the default password, or the password it replaces); `401` invalid credentials; `403 {error, password_change_required: true}` the password is the generated first one or the default one and `new_password` is missing; `429` throttled. |
| `POST /api/logout` | none | none | `200 {ok}`; clears the cookie. |
| `GET /api/session` | session | none | `200 {session_id, user_id, login, level, tenant_id, global}`: `session_id` is the value `X-TheWatcher-Session` takes; `level` is `viewer`, `operator` or `admin`, read again on every request; `tenant_id` is the user's own tenant, whichever tenant the request names; `global` is true for the global tenant. |

## Groups and users

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/groups` | viewer | none | The tenant's three groups, `viewer`, `operator`, `admin`: array of `{group_id, name}`. Groups are built in: they are not created, renamed or deleted. |
| `POST /api/groups/:id/members` | admin | `{user_id}` | `{ok}`; puts the user in the group (a member already in it changes nothing). `400` a `user_id` that is not a positive integer, `403` a group or user of another tenant, `404` unknown group or user. Audited as `group_member_add`. |
| `DELETE /api/groups/:id/members/:user_id` | admin | none | `{ok}`; takes the user out of the group. A user whose last group it was is put in `viewer`. `403` a group or user of another tenant, `404` unknown group or user, `409` `viewer` is the user's only group, the user is the tenant's last enabled admin, or the built-in admin leaving `admin`. Audited as `group_member_remove`. |
| `GET /api/users` | viewer | none | The tenant's users: array of `{user_id, login, level, built_in, disabled, group_ids}`. |
| `POST /api/users` | admin | `{login, password, group?}` (`group` is `viewer`, `operator` or `admin`, `viewer` when left out) | `200 {user_id}`; the user is created in the caller's tenant with that group. `400` a login that is not an email address or is over 254 bytes, a `password` that is not a [new password](#authentication), or another `group`; `409` the login is taken, in any tenant and whatever its capitals. |
| `PUT /api/users/:id/disable` | admin | none | `{ok}`; revokes the user's sessions in the same transaction. `403` another tenant's user, `404` unknown or built-in user, `409` the tenant's last enabled admin. |
| `PUT /api/users/:id/enable` | admin | none | `{ok}`; leftover sessions are dropped only on a real disabled-to-enabled change. `403` another tenant's user, `404` unknown user. |
| `DELETE /api/users/:id` | admin | none | `{ok}`. `403` another tenant's user, `404` unknown or built-in user, `409` the tenant's last enabled admin. |
| `PUT /api/users/:id/password` | viewer; own account, or admin for any user of the tenant | `{password, current_password?}` | `{ok}`. `400` when `password` is not a [new password](#authentication) (fewer than 15 characters, the default password, or the user's current one). Changing your own password needs `current_password`: `400` when it is missing, `403` when it is wrong, `429` when too many wrong guesses were made. An admin's reset of another user's password ends that user's sessions and makes them choose a new password at their next sign-in (`403 {password_change_required: true}` until they send `new_password`), so the admin never knows the password they go on with. `403` another user's account for a non-admin (checked before the id is looked up), `403` another tenant's user for an admin, `404` unknown user. |

A user's level changes only through group membership. `POST /api/groups` and
`PUT /api/users/:id` were removed in 0.13.0 and answer `404`.

## Agents

"Agent access" means the agent must be one of the caller's tenant (see
Levels and tenants): `404` when it does not exist, `403` when it is another
tenant's. An agent joins the tenant whose enrollment token it sends (see
[Enrollment token](#enrollment-token)).

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/pending-enrollments` | viewer | none | Array of the tenant's agent records awaiting approval. |
| `GET /api/agents` | viewer | none | Array of the tenant's approved agents. Each agent carries `config_revision` (a hash of what the Configure modal saves) and `indicator_status` (`{indicator: status}`, the status engine's verdict per indicator). |
| `POST /api/agents/:id/approve` | operator, agent access | none (a body is ignored) | `{ok}`. `409` the agent is not pending, its tenant is suspended, or its public key is already bound to another approved agent of any tenant. |
| `POST /api/agents/:id/reject` | operator, agent access | none | `{ok}`. `404` unknown agent, `409` the agent is not pending (a pending agent has no key in ZAP yet, so none is removed). |
| `DELETE /api/agents/:id` | admin, agent access | none | `{ok}`. Removes the agent, its metrics and alerts, and in one transaction its silences, maintenance windows, agent runbooks and its id in views, so a re-enrolled agent starts clean. A view whose stored config cannot be decoded and mentions the agent makes the delete fail with `500` (nothing is deleted) rather than keeping the id. |
| `POST /api/agents/:id/command` | operator, agent access | `{command_type, args?}` (`args` is an array of at most 4096 integers from 0 to 255, checked before it becomes bytes; omitted and empty are valid) | `{ok, command_id}`. `400` malformed body, `command_type` that is not an integer from 0 to 255 (it is never wrapped), or unknown `command_type`; `400` for SET_INTERVAL (1), SET_PROCESS_LIMIT (2), PAUSE (4) and RESUME (5), which must go through `set_interval`, `set_process_limit`, `pause` and `resume` so what they change is stored; `409` the agent is offline. The body is validated first, so an invalid body is `400` for an offline agent too; `409` is only for a valid request. |
| `POST /api/agents/:id/set_interval` | operator, agent access | `{interval_seconds}` | `{ok}`; saved and sent to the agent. `400` invalid body (checked before the agent state), `409` the agent is offline. |
| `POST /api/agents/:id/set_process_limit` | operator, agent access | `{limit}` | `{ok}`; saved and sent to the agent. `400` invalid body (checked before the agent state), `409` the agent is offline. |
| `POST /api/agents/:id/thresholds` | operator, agent access | `{thresholds: {cpu, memory, disk, network: {warning_pct_of_avg, degraded_pct_of_avg, critical_pct_of_avg}}}`, values finite, above zero and increasing | `{ok}`. |
| `POST /api/agents/:id/collector_config` | operator, agent access | `{collection_interval, process_limit, heartbeat_interval?, collector_config, runbook_markdown?, config_revision?}` | `{ok}`. Only an admin may add, edit or remove log monitors (`403`), whatever their source (file, journal or Event Log; see [Configuration](configuration.md#per-agent-collector-configuration)). `config_revision` (from `GET /api/agents`) makes the save conditional: `409` when someone else changed the configuration since. |
| `POST /api/agents/:id/maintenance` | operator, agent access | `{reason?, until_ms?}` (`until_ms` 0 or omitted means until resumed) | `{ok}`; pauses the agent and clears its active alerts. |
| `POST /api/agents/:id/pause` | operator, agent access | none | `{ok}`; enters maintenance and queues PAUSE. |
| `POST /api/agents/:id/resume` | operator, agent access | none | `{ok}`; leaves maintenance at once, connected or not, and sends RESUME: now if the agent is reachable, otherwise when it is next heard from (it stays paused through a lost connection). `409` the agent's tenant is suspended. |
| `POST /api/agents/:id/restart_collectors` | operator, agent access | none | `{ok}`; queues RESTART_COLLECTORS. |
| `POST /api/agents/:id/disconnect` | operator, agent access | none | `{ok}`; queues DISCONNECT. |
| `POST /api/agents/:id/get_status` | operator, agent access | none | `{ok}`; queues an immediate report. |
| `POST /api/agents/:id/description` | operator, agent access | `{description}` | `{ok}`. |
| `POST /api/agents/:id/runbook` | operator, agent access | `{markdown}` | `{ok}`. |
| `GET /api/agents/:id/history` | viewer, agent access | `?limit=` | Array of status transitions `{id, agent_id, indicator, old_status, new_status, message, created_at}`. |
| `GET /api/agents/:id/log-matches` | viewer, agent access | `?limit=` | Array of `{match_id, agent_id, indicator_name, path, matched_line, severity, created_at}`. `path` is the file for a file monitor, `journal:<unit>` for a journal monitor and `eventlog:<channel>` for an Event Log monitor. |
| `GET /api/uptime/:id` | viewer, agent access | `?days=` | `{agent_id, days, uptime_percent, actual_samples, expected_samples}`. |

## Enrollment token

Each tenant has one enrollment token: 48 hexadecimal characters. A new agent
enrolls into the tenant whose token it sends
([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)). Both
routes act in the caller's tenant, so a global admin names another tenant with
`X-TheWatcher-Tenant`. The answers carry `Cache-Control: no-store`.

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/enrollment-token` | admin | none | `{token, created_at}`. `403` for a viewer or operator, `401` without a session. |
| `POST /api/enrollment-token` | admin | none | Replaces the token at once and answers the new `{token, created_at}`. New agents must use it; agents already approved keep working. Audited as `enrollment_token_regenerate`, never with the token. `403` and `401` as above. |

## Metrics

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/metrics` | viewer | none | Array of `{agent_id, timestamp_ms, metrics}` for the latest sample of each of the tenant's agents. A row that cannot be decoded is logged and skipped. |
| `GET /api/metrics/:id` | viewer, agent access | `?limit=` | Same shape, newest first, undecodable rows skipped. |
| `GET /api/metrics/:id/series` | viewer, agent access | `?since=&until=&points=` (`since` and `until` in milliseconds; the last 24 hours without them) | The metric history as series, below. `400` when `since` is not before `until` or they are more than 366 days apart. |

A series answer is `{agent_id, since, until, bucket_ms, sample_ms,
collection_interval, samples, first_sample, last_sample, times, series}`. The
window is cut into at most `points` buckets of `bucket_ms`, and `times` holds
one time per bucket that has a reading. Each entry of `series` is `{measure,
item, unit, avg, min, max, summary}`: `avg`, `min` and `max` have one value per
entry of `times` (`null` without a reading, and for a process before the server
first looked for it), and `summary` is `{avg, min, max,
p95, last}` over the whole window. `item` is the mount point, interface or
process name, and empty for the host's own measures.

| Unit | Measures |
| --- | --- |
| `percent` | `cpu`, `memory`, `swap`, `disk` |
| `load` | `load_1m`, `load_5m`, `load_15m` |
| `bytes_per_second` | `disk_read`, `disk_write` |
| `mbps` | `network`, `network_in`, `network_out` |
| `count` | `network_errors`, `network_drops`, `process`, `logins` |

Load, swap, disk rates, errors and drops are left out when every reading is
zero. At most 21,000 readings are used, a week of the default 30-second ones.
A longer window uses one reading per `sample_ms`, spread evenly, so a short
peak in it can be missed. History goes back only as far as
`metrics_retention_days`.

## Alerts

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/alerts` | viewer | `?include_archived=1`, `?limit=`, `?offset=` or the cursor `?before_created_at=&before_alert_id=` | Array of the tenant's alerts: `{alert_id, agent_id, indicator, old_status, new_status, message, created_at, acknowledged_by, acknowledged_at, deleted_at, note, escalated_at, runbook_url, runbook_markdown}`. |
| `GET /api/alerts/unacknowledged` | viewer | `?limit=`, `?offset=` or the cursor `?before_created_at=&before_alert_id=` | Same shape, active and unacknowledged only. |
| `POST /api/alerts/:id/ack` | operator | optional `{note}` | `{ok}`. `404` unknown alert, or an archived one of the tenant, `403` the alert's agent is another tenant's (also for another tenant's archived alert: it still exists). |
| `POST /api/alerts/bulk-ack` | operator | `{alert_ids, note?}` | `{ok, count}`. Ids that do not exist, are archived or are another tenant's are skipped and not counted. `400` for a non-integer id, over 1000 ids or a `note` that is not a string. The dashboard splits a larger selection into sequential batches of 1000; if a later batch fails, the earlier batches stay applied. |
| `POST /api/alerts/bulk-archive` | operator | `{alert_ids}` | `{ok, count}`, with the same rules. The dashboard batches by 1000 ids as for bulk-ack, and earlier batches stay applied if a later one fails. |
| `DELETE /api/alerts/:id` | operator | none | `{ok}`; archives (soft-deletes) the alert. `404`, `403` as for ack. |

## Maintenance windows and silences

Users list, create and delete the entries of their own tenant. `"*"` means
every agent of the tenant, never another tenant's, and operators may use it.

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/maintenance-windows` | viewer | none | Array of the tenant's `{window_id, agent_id, start_ms, end_ms, reason, created_by, created_at}`. |
| `POST /api/maintenance-windows` | operator | `{agent_id?, start_ms, end_ms, reason?}` (`agent_id` defaults to `*`) | `{window_id}`. `400` if `end_ms` is not after `start_ms`, `403` another tenant's agent, `404` unknown agent. |
| `DELETE /api/maintenance-windows/:id` | operator | none | `{ok}`. `403` another tenant's window, `404`. |
| `GET /api/silences` | viewer | none | Array of the tenant's `{silence_id, agent_id, indicator, reason, until_ms, created_by, created_at}`. |
| `GET /api/indicators` | viewer | none | Array of `{name, label, qualifier}`: the indicator kinds alerts are raised on. A silence or runbook for a kind (`disk`) also covers its per-item indicators (`disk:/`). |
| `POST /api/silences` | operator | `{agent_id?, indicator?, reason?, until_ms}` (`agent_id` and `indicator` default to `*`; `indicator` is stored in the engine's spelling, 1 to 256 characters) | `{silence_id}`. `400` if `until_ms` is not in the future, `403` another tenant's agent, `404` unknown agent. |
| `DELETE /api/silences/:id` | operator | none | `{ok}`. `403` another tenant's silence, `404`. |

## Views

A view is a named list of the tenant's agents. It is private to its owner, or,
when public, visible to everyone in the tenant.

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/views` | viewer | none | The views the caller can see, their own and the tenant's public ones: array of `{view_id, name, owner_user_id, owner_login, is_public, agent_ids, created_at}`. |
| `GET /api/views/:id` | viewer | none | One view. `403` another user's private view or another tenant's view, `404`. |
| `POST /api/views` | operator | `{name, is_public?, agent_ids?}` | `201` with the view. `400` over a limit, `agent_ids` that is not an array, or an agent of another tenant; `404` an agent in `agent_ids` does not exist. |
| `PUT /api/views/:id` | viewer; its owner, or an operator or admin for a public view | any of `name`, `is_public`, `agent_ids` | The updated view. `400` and `404` as for create, `403` a view the caller may not change, or a viewer making a private view public (only an operator or admin may). Only what the request supplies is validated, and the agent checks apply only to agents the request adds: agents already stored in the view are not checked, so a view holding an old stale id can be renamed or re-saved, and a legacy over-long agent list can be renamed. Create (`POST`) checks every agent. |
| `DELETE /api/views/:id` | viewer; its owner, or an operator or admin for a public view | none | `{ok}`. `403` a view the caller may not delete, `404`. |

## Runbooks

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/runbooks` | viewer | none | The tenant's runbooks: array of `{runbook_id, agent_id, indicator, status, url, markdown, notes, created_by, created_at}`. |
| `POST /api/runbooks` | operator; a generic runbook (no `agent_id`, for every agent of the tenant) needs an admin, an agent runbook an operator with access to the agent | `{status, url, agent_id?, indicator?, notes?}` (`status` is `yellow`, `amber` or `red`; `url` is an `http://` or `https://` URL without spaces, at most 2048 bytes; `indicator` defaults to `*`) | `201` with the runbook. `400` over a limit or a URL that is not one (a bracketed host must be a valid IPv6 address), `403` another tenant's agent, `404` unknown agent. |
| `DELETE /api/runbooks/:id` | operator; same rule as creating it | none | `{ok}`. `403` another tenant's runbook, `404`. |

## Settings and reports

Each tenant has its own settings (ADR-0018): its alert webhook, offline and
escalation timeouts, and scheduled report. They are read and changed in the
tenant the request acts in, so a global operator or admin changes another
tenant's by naming it in `X-TheWatcher-Tenant`. The retention periods cover the
whole server and are in [Control Panel](#tenants-and-control-panel).

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/settings` | operator | none | The acting tenant's `{webhook_url, offline_after_seconds, escalation_timeout_seconds, reports_enabled, reports_schedule, reports_hour, reports_day_of_week, reports_webhook_url, webhooks_masked}`. A stored value that is not a number is reported as its default. An operator sees the webhook URLs masked and `webhooks_masked: true`; an admin sees them whole. |
| `PUT /api/settings` | operator | any of the fields above but `webhooks_masked` | `{ok}`. Each field has its own type: a whole number for the numeric settings, a boolean for `reports_enabled`, a string for `reports_schedule` and the webhook URLs. A field of the wrong type, or a value outside what it allows, is `400`, and then nothing is stored. Allowed: `offline_after_seconds` 10 to 86400, `escalation_timeout_seconds` 60 to 604800, `reports_schedule` `daily` or `weekly`, `reports_hour` 0 to 23, `reports_day_of_week` 0 to 6, a webhook URL empty (off) or a plain `http://` URL at most 2048 bytes whose host is not a loopback, private or other restricted address ([ADR-0024](adr/0024-every-tenants-webhooks-stay-off-internal-addresses.md)). A retention field is `400`: it is a server setting. Only an admin may change a webhook URL (`403` otherwise); the masked form or an omitted field means unchanged. Audited as `settings_update` with the keys changed, never the values. |
| `POST /api/reports/send` | operator | none | `{sent, report}`; builds the acting tenant's fleet digest and sends it to its report webhook now. `409` the tenant is suspended (a global admin working in it): a suspended tenant gets no digest. |

## Tenants and Control Panel

A tenant is shown as `{tenant_id, name, global, suspended, created_at,
agent_count, user_count}`. A change to an agent or user of another tenant is
made by naming that tenant in `X-TheWatcher-Tenant` and using the usual route:
there are no cross-tenant action routes.

| Route | Level | Request | Response and errors |
| --- | --- | --- | --- |
| `GET /api/tenants` | viewer | none | Array of tenants by id: every tenant for a user of the global tenant, whichever tenant it names; only their own for anyone else. |
| `POST /api/tenants` | global admin | `{name, admin_login}` | `201 {tenant_id, admin_user_id, admin_password}`: the tenant, its three groups and its first admin, in one transaction. `admin_password` is generated, shown only in this answer and never logged; it must be changed at the first sign-in. `400` a `name` that is empty, over 64 bytes, begins or ends with spaces or holds a control character, or an `admin_login` that is not an email address; `409` the name or the login is taken. Audited as `tenant_create`. |
| `PUT /api/tenants/:id` | global admin | `{name}` | `{ok}`; renames the tenant, the global one included. `400` as above, `404` unknown tenant, `409` the name is taken. Audited as `tenant_rename`. |
| `POST /api/tenants/:id/suspend` | global admin | none | `{ok}`; the tenant's users are signed out and cannot sign in, its approved agents are cut off (their keys are held in ZAP, which refuses new connections; a server restarted meanwhile does not load the keys, which refuses them too; the server drops every frame they send, with CURVE or without, and sends them no command: a command route for one of them answers `409`, and a command queued before the suspension is never sent), and its pending agents cannot be approved. `404` unknown tenant, `409` the global tenant. Audited as `tenant_suspend`. |
| `POST /api/tenants/:id/resume` | global admin | none | `{ok}`; the users may sign in again (their old sessions stay ended) and the approved agents' keys are accepted again; a connection an agent kept open through the suspension delivers again without reconnecting. `404` unknown tenant, `409` the global tenant. Audited as `tenant_resume`. |
| `DELETE /api/tenants/:id` | global admin | none | `{ok}`; deletes a suspended tenant with no agents, and with it its groups, users, sessions, settings, enrollment token, views, silences, maintenance windows and runbooks. Delete its agents first, in the tenant. `404` unknown tenant, `409` the global tenant, a tenant that is not suspended, or one that still has agents. Audited as `tenant_delete`. |
| `GET /api/control/settings` | global admin | none | The server's retention periods in days: `{metrics_retention_days, status_history_retention_days, alerts_retention_days, log_matches_retention_days}`. A stored value that is not a number is reported as its default. |
| `PUT /api/control/settings` | global admin | any of the fields above | `{ok}`. Allowed: `metrics_retention_days` 1 to 365, the others 1 to 3650; a value of the wrong type or out of range is `400`, and then nothing is stored. Audited as `server_settings_update` with the keys changed. |
| `GET /api/control/agents` | global admin | none | Every agent on the server: array of `{agent_id, hostname, platform, ip_address, approved, rejected, connected, maintenance, last_seen, tenant_id, tenant_name}`. |
| `GET /api/control/users` | global admin | none | Every user on the server by tenant, then login: array of `{user_id, login, level, built_in, disabled, password_change_required, tenant_id, tenant_name}`. |
