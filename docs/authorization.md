# API authorization policy

Who may call what. Every user belongs to one tenant and acts inside it
([ADR-0018](adr/0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)),
and what they may do there is the level of their groups
([ADR-0019](adr/0019-permissions-come-from-three-built-in-groups-in-each-tenant.md)).
The table at the end is enforced by `server-rs/tests/api_authorization_matrix.rs`:
every route registered in `server-rs/src/api/` is called once per level, against
a record of the caller's tenant and one of another tenant, and must return the
status stated there. A new route needs a row in that test and a line here.

## Tenants

- A tenant owns its users, agents, silences, maintenance windows, runbooks and
  views. Alerts belong to the tenant of their agent.
- A request acts inside one tenant (`session.tenant_id`): lists hold that
  tenant's records only, and a route that names another tenant's record
  answers 403. It is the user's own tenant unless a user of the global tenant
  names another in the `X-TheWatcher-Tenant` header; the user's own stays in
  `session.user_tenant_id`.
- The **global tenant** (id 1, "Global") holds the built-in admin
  `thewatcher`. Its users act in any tenant at their own level by naming it.
  Anyone else naming a tenant other than their own gets 403, before the
  tenant is looked up, so tenant ids cannot be probed; a malformed value is
  400 and an unknown tenant named by a global user 404
  (`Api::current_session` in `api/auth.rs`).
- What belongs to the whole server answers only to a global user acting in
  the global tenant (`Api::require_global_level`): changes to tenants and
  Control Panel's lists and retention settings (admins). A tenant's own
  settings and report are not: they are read and changed in the tenant acted
  in. A global user naming another tenant gets that tenant's
  answer, 403. Reading the tenants (`GET /api/tenants`) is not one of them:
  anyone signed in reads it, a user of the global tenant getting every tenant
  whichever tenant it names, anyone else only their own.
- Self-service is the user's own whichever tenant is named, and the header is
  not read for it (`Api::require_signed_in`): `GET /api/session` reports the
  user's own session, and a user changes their own password, whatever the
  header holds.
- A suspended tenant's users cannot sign in and its sessions are ended; a
  global user may still name it, to delete its agents before the tenant.
- A new agent joins the tenant whose enrollment token it sends, and its
  pending enrollment is that tenant's
  ([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)). A
  tenant's admins read and replace its token, and so do global admins working
  in it.

## Levels

Each tenant has three built-in groups, `viewer`, `operator` and `admin`, and
nothing else: groups are not created, renamed or deleted. A user's level is the
highest of their groups. It is read with the session on every request, so
adding a user to a group or taking them out of one applies to their next
request without signing in again.

| Level | Can change things in their tenant |
|-------|-----------------------------------|
| `admin` | everything an operator can, plus users and group membership, deleting agents, generic runbooks, the log monitors of an agent's collector configuration and the tenant's webhook URLs |
| `operator` | agents (commands, settings, thresholds, collector configuration, enrollment), alerts, silences, maintenance windows, agent runbooks, views, the tenant's settings and report (webhook URLs: admins only) |
| `viewer` | nothing; reads the tenant's records |

Membership rules, enforced by the store in the same transaction as the change:

- A user is always in at least one group. Taking a user out of their last
  group puts them in `viewer`; taking them out of `viewer` when it is their
  only group is refused (409).
- A tenant keeps at least one enabled admin: taking the last one out of
  `admin`, disabling them or deleting them is refused (409). Disabled admins
  do not count.
- The built-in admin `thewatcher` always stays in the global tenant's `admin`
  group (409), and cannot be disabled or deleted (404, as before).

## Logins

Every account signs in with an email address
([ADR-0020](adr/0020-users-sign-in-with-an-email-address.md)), except the
built-in `thewatcher`. A login is at most 254 bytes, has exactly one `@` with
text on both sides, and no spaces or control characters. It is kept as typed
and found without regard to capitals: `Ann@Example.com` and `ann@example.com`
are the same account, and one address is one account on the whole server,
whatever its tenant. The sign-in throttle counts by the same lower-cased login.

## Status codes

| Status | Meaning |
|--------|---------|
| 401 | no valid session |
| 403 | the level is too low for the route, or the record exists but belongs to another tenant |
| 404 | the id does not exist. Order: level first, then existence, then tenant: an unknown agent, alert, user, group, silence, window, runbook or view is 404 for every level the route allows. An agent named in a request body that does not exist is a 404 too (`docs/api.md`). |
| 400 | malformed body, or a value that is not allowed (a view naming another tenant's agent is a 400) |
| 409 | the request conflicts with current state: an agent that is not pending, a duplicate key or login, a stale configuration revision, or a membership change the rules above refuse |

The API answers 403, not 404, for a record that exists in another tenant.
Agent ids are visible names and the other ids are small integers, so hiding
existence would not hide much, and one rule is easier to test; the cost is
that a user can learn that an id exists in some other tenant
(`docs/threat-model.md`). Do not change a single route to 404 without changing
the rule.

## Rules worth knowing

- **Pending enrollments** are listed to any level of the tenant the agent will
  join, which in this release is the global tenant. Approving or rejecting
  needs `operator`. Approval takes no body (one sent is ignored): agents have
  no groups any more. It is refused with 409 when the agent is not pending or
  its key is already bound to another agent, checked across every tenant
  ([ADR-0022](adr/0022-tenants-share-the-servers-one-curve-key.md)).
- **Reject** applies to pending agents only: unknown is 404, already approved
  or rejected is 409, and nothing changes in either case.
- **Deleting an agent** needs `admin` of its tenant (404 for an unknown id).
  Because reject applies to pending agents only, deleting is also how an
  approved agent is revoked.
- **Users.** Any level lists its tenant's users with their levels and group
  ids. Creating, disabling, enabling and deleting users needs `admin`;
  `POST /api/users` takes `{login, password, group}`, `group` being the new
  user's first group (`viewer` when left out). A login already taken, in any
  tenant, is a 409. A user's level changes only through group membership:
  `POST /api/groups/:id/members` and `DELETE /api/groups/:id/members/:user_id`,
  both `admin`. The dashboard's Groups tab makes these calls, one user per
  click.
- **Passwords.** Permission is checked before the user is looked up: anyone but
  an admin gets 403 for every id except their own, whether or not it exists.
  An admin sees 404 for an unknown id and 403 for another tenant's user.
- **First-sign-in passwords.** Two passwords open no session: the one
  generated for the built-in admin `thewatcher` when its database was created,
  while that account still has it
  ([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)),
  and the published default `look_at_me`, for any account that has it (the
  same ADR). A login with either is answered 403 with
  `password_change_required`, after the password and the account have been
  checked as for any login, so a wrong password or a disabled account still
  gets 401. The login succeeds only when it also carries `new_password`,
  which replaces the password and ends the account's other sessions in the
  same transaction, under the change lock. A new password, here or wherever
  one is chosen, must have at least 15 characters, must not be `look_at_me`
  and must not be the current password, or it is refused with 400.
- **Log monitors.** A collector configuration save that changes the agent's
  log monitors needs `admin`: they name files and journals on the agent's
  host. Operators may save every other part of the configuration.
- **Configure saves and concurrent edits.** `GET /api/agents` returns a
  `config_revision` for each agent, a hash of the fields the Configure modal
  saves. `collector_config` accepts it back as `config_revision`; if the agent
  has changed since, the save is refused with 409 and nothing is written.
  Leaving it out saves unconditionally. The runbook endpoint takes the same
  lock as the Configure save, so a runbook edit cannot be silently reverted by
  a save that read the agent earlier.
- **Access revoked while a request waits.** Every change of access (a group
  membership, creating, disabling, enabling or deleting a user, a password
  change, an agent's deletion) holds the change lock, as do the routes that
  check and then change agents (their settings and thresholds included),
  views and users. Those routes check the caller's level and tenant again
  once they hold it, so a request that waited while its access was revoked
  gets the answer its new access gets (403 for a level now too low) and
  changes nothing. A self-service password change is the one exception: its
  store write itself applies only while the request's session is still live.
- **Views.** Visibility is decided in one place in the API
  (`view_visible_to_session`): a view is visible to its owner, and to every
  user of its tenant when it is public. Its owner edits and deletes it at any
  level (a viewer keeps a view made while they were an operator), and so does
  any operator or admin of the tenant when it is public. Making a private view
  public shows it to the whole tenant, so it needs an operator or admin, as
  creating one does: a viewer who tries is refused with `403`. A view may name
  only its tenant's agents. The agents a create names, and those an update
  adds, are checked: an unknown one is a 404 and another tenant's a 400. Ids
  the view already holds are not checked again, so a view can still be renamed
  or saved with an id it holds even when that agent no longer exists. Deleting
  an agent removes its id from every view in the same transaction.
- **Maintenance windows and silences.** Operators manage them for their
  tenant's agents. `*` means every agent of the tenant, never another
  tenant's, and operators may create and delete it.
- **Runbooks.** Operators create and delete runbooks for an agent of their
  tenant. A generic runbook (no agent) applies to every agent of the tenant
  and needs `admin`.
- **Settings and reports belong to each tenant** (ADR-0018): its alert
  webhook, offline and escalation timeouts and scheduled report. Its
  `operator`s and `admin`s read and change them, and a viewer gets 403; a
  global operator or admin changes another tenant's by acting in it. The
  retention periods cover the whole server and are only in Control Panel
  (`/api/control/settings`, global admins); `PUT /api/settings` refuses them
  with 400.
  **Webhook URLs are admin-only.** `GET /api/settings` returns the full
  `webhook_url` and `reports_webhook_url` to an admin of the tenant (or a
  global admin acting in it). An operator gets them
  masked to scheme and host plus `/…` (credentials, path and query dropped;
  an empty URL stays empty) and `webhooks_masked: true`. A `PUT` from an
  operator that carries a webhook field other than its masked form, including
  an empty value and the exact stored URL, is a 403 and writes nothing: the
  value is never compared with the stored URL, so the answer cannot be used
  to guess the secret. The masked form or an omitted field changes nothing,
  and the masked form is never stored over a real URL, for any level (an
  admin compares raw values). Other settings stay writable by operators.
  Every tenant's webhooks, the global tenant's included, are refused when
  saved and when sent if they reach a loopback, private or other internal
  address
  ([ADR-0024](adr/0024-every-tenants-webhooks-stay-off-internal-addresses.md)).

## Level x route table

`-` means 401 (no session) for the first column. Columns: none, admin, operator,
viewer, each acting in its own tenant. A user of the global tenant acting in
another tenant through the header gets exactly what that tenant's own user of
the same level gets, but for `GET /api/tenants`, which answers every tenant to
a global user and only their own to anyone else; a user of any other tenant
who names a tenant not
their own gets 403 on every route that needs a session but their own session
and password; the test checks both. A "scoped" route names a record: one of
the caller's tenant gets the status in the column, one of another tenant gets
403, and an unknown id gets 404.

| Route | none | admin | operator | viewer |
|-------|------|-------|----------|--------|
| `POST /api/login`, `POST /api/logout` | public | | | |
| `GET /api/session` | 401 | 200 | 200 | 200 |
| `GET /api/groups` | 401 | 200 | 200 | 200 |
| `POST /api/groups/:id/members`, `DELETE /api/groups/:id/members/:user_id` (scoped: group and user) | 401 | 200 (409 by the membership rules) | 403 | 403 |
| `GET /api/users` | 401 | 200 | 200 | 200 |
| `POST /api/users` | 401 | 200 (409 login taken) | 403 | 403 |
| `PUT /api/users/:id/disable`, `/enable`, `DELETE /api/users/:id` (scoped) | 401 | 200 (404 unknown or built-in, 409 last admin) | 403 | 403 |
| `PUT /api/users/:id/password` | 401 | any user of the tenant (scoped) | own | own |
| `GET /api/alerts`, `/unacknowledged` | 401 | 200 | 200 | 200 |
| `POST /api/alerts/:id/ack`, `DELETE /api/alerts/:id`, `bulk-ack`, `bulk-archive` (scoped) | 401 | 200 | 200 | 403 |
| `GET /api/pending-enrollments` | 401 | 200 | 200 | 200 |
| `GET /api/enrollment-token`, `POST /api/enrollment-token` (the acting tenant's) | 401 | 200 | 403 | 403 |
| `POST /api/agents/:id/approve`, `/reject` (scoped) | 401 | 200 (409 not pending) | 200 (409 not pending) | 403 |
| `GET /api/agents`, `GET /api/metrics` | 401 | 200 | 200 | 200 |
| `DELETE /api/agents/:id` (scoped) | 401 | 200 | 403 | 403 |
| `GET /api/metrics/:id`, `/series`, `/log-matches`, `/history`, `GET /api/uptime/:id` (scoped) | 401 | 200 | 200 | 200 |
| `POST /api/agents/:id/` `command`, `set_interval`, `set_process_limit`, `thresholds`, `collector_config`, `maintenance`, `pause`, `resume`, `restart_collectors`, `disconnect`, `get_status`, `description`, `runbook` (scoped) | 401 | 200 | 200 (403 for a log monitor change) | 403 |
| `GET /api/maintenance-windows`, `GET /api/silences`, `GET /api/indicators` | 401 | 200 | 200 | 200 |
| `POST /api/maintenance-windows`, `POST /api/silences`, and `DELETE` of either (scoped; `*` allowed) | 401 | 200 | 200 | 403 |
| `GET /api/settings`, `PUT /api/settings`, `POST /api/reports/send` (the acting tenant's) | 401 | 200 | 200 (webhook URLs masked, read-only) | 403 |
| `GET /api/runbooks` | 401 | 200 | 200 | 200 |
| `POST /api/runbooks`, `DELETE /api/runbooks/:id` (scoped) | 401 | 200/201 | 200/201 for an agent's runbook, 403 for a generic one | 403 |
| `GET /api/views`, `GET /api/views/:id` | 401 | visible views | visible views | visible views |
| `POST /api/views` | 401 | 201 | 201 | 403 |
| `PUT` / `DELETE /api/views/:id` | 401 | own, or public | own, or public | own (403 to make it public) |
| `GET /api/tenants` | 401 | 200 (every tenant for a user of the global tenant, whichever tenant it names; its own for anyone else) | 200 (likewise) | 200 (likewise) |
| `POST /api/tenants` | 401 | 201 in the global tenant (409 name or login taken), 403 elsewhere | 403 | 403 |
| `PUT /api/tenants/:id`, `POST /api/tenants/:id/suspend`, `/resume` | 401 | 200 in the global tenant (404 unknown, 409 the global tenant for suspend and resume, 409 name taken for rename), 403 elsewhere | 403 | 403 |
| `DELETE /api/tenants/:id` | 401 | 200 in the global tenant for a suspended tenant with no agents (404 unknown, 409 otherwise), 403 elsewhere | 403 | 403 |
| `GET /api/control/agents`, `GET /api/control/users`, `GET /api/control/settings`, `PUT /api/control/settings` | 401 | 200 in the global tenant, 403 elsewhere | 403 | 403 |

Removed in 0.13.0, now 404 as unknown routes: `POST /api/groups` (groups are
built in), `PUT /api/users/:id` (levels come from group membership) and
`POST /api/agents/:id/groups` (agents belong to a tenant, not to groups).

The exact per-row statuses, including the other-tenant cases, are in the test.

## Known gaps (not changed here)

- A non-numeric id in a path (`/api/alerts/abc/ack`, `/api/views/abc`)
  is answered 500 by some routes and 400 by others; the validation work
  (#184) makes it a uniform 400.
