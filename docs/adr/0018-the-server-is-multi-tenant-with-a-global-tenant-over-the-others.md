# ADR-0018: The server is multi-tenant, with a global tenant over the others

Status: Accepted
Date: 2026-12-10

## Context

A server watched the agents of one organisation. Groups narrowed what a user
could see. An agent and a user shared a group, and the user's role set the
reach: a `group_*` role covered the user's own groups, and a `global_*` role
covered every group. Settings, scheduled reports, runbooks and the enrollment
token were the same for everyone on the server.

On 2026-12-10 the project owner asked for one server to host several customers,
called tenants. Each tenant sees only its own agents and users, and one tenant
administers the rest. The owner made these choices:

- The first tenant, created with a new database, is the global tenant. Its
  users can view every other tenant.
- A dropdown to the left of the date and time in the dashboard's top bar lists
  the tenants, with "Control Panel" as its first entry. Choosing a tenant shows
  the dashboard as that tenant's users see it. Control Panel is where the whole
  server is administered: its tenants, and every agent and user on it.

How permissions work inside a tenant is in
[ADR-0019](0019-permissions-come-from-three-built-in-groups-in-each-tenant.md).
How an agent joins a tenant is in
[ADR-0021](0021-each-tenant-enrolls-agents-with-its-own-token.md).

## Decision

Each of the following belongs to exactly one tenant: an agent, a user, a group,
an enrollment token, a view, a silence, a maintenance window, a runbook and a
tenant setting. Alerts, metrics, status history and log matches belong to their
agent, and so to its tenant. Every query the API makes covers one tenant only.

- **The global tenant.** The first start of a new database creates it, and puts
  the built-in `thewatcher` account in its admin group. It can never be
  suspended or deleted.
- **Access to other tenants.** A user in one of the global tenant's groups has
  the same level in every tenant: a global viewer can read any tenant, a global
  operator can operate any tenant, and a global admin can administer any
  tenant. Users of any other tenant see only their own. Only the global tenant's
  admins see Control Panel, and only they create, suspend and delete tenants.
- **The chosen tenant is sent with each request.** The dashboard sends the
  tenant it is showing in a request header. On every request, the server checks
  that the caller may see that tenant. A request without the header acts on the
  caller's own tenant. A user outside the global tenant who names another
  tenant gets `403`. The session does not store the choice.
- **Acting in another tenant.** A global user acts at their own level, not as
  one of that tenant's users. The audit log records the global user and the
  tenant they acted in.
- **Settings per tenant.** Each tenant has its own alert webhook, scheduled
  report settings and report webhook, escalation timeout and offline timeout.
  Thresholds stay per agent, as before. The retention periods for metrics,
  alerts, status history and log matches cover the whole server and are set in
  Control Panel.
- **A new tenant's first admin.** The form that creates a tenant asks for its
  first admin's email address
  ([ADR-0020](0020-users-sign-in-with-an-email-address.md)). The server
  generates that account's password and shows it once to the global admin who
  created the tenant. It must be changed at the first sign-in, as
  [ADR-0016](0016-the-first-admin-password-is-generated-and-shown-at-install.md)
  requires for `thewatcher`.
- **Suspending and deleting.** A suspended tenant keeps its data, but its users
  cannot sign in, its agents' connections are refused and its token enrolls
  nothing. A tenant can be deleted only when it is suspended and has no agents
  left. Deleting it removes its users, groups, token, settings, views, silences,
  maintenance windows and runbooks.

## Alternatives considered

- **Use the existing groups as tenants.** This is attractive because groups
  already narrow what a user sees, and the authorization test already checks
  them. Rejected: groups share settings, runbooks and the enrollment token, and
  a `global_*` role crosses every group by design. A tenant needs a boundary
  that only the global tenant can cross.
- **A database, or a PostgreSQL schema, for each tenant.** This gives the
  strongest separation, because a forgotten filter cannot reach another
  tenant's rows. Rejected because of the cost:
  - SQLite would need one file per tenant;
  - Control Panel would need one query per tenant for each list;
  - every schema change would run once per tenant;
  - an active/standby pair would have to agree on the set of databases.
- **Store the chosen tenant in the session.** This is simpler for the API,
  which already reads the user from the session. Rejected: two browser tabs of
  the same user would share one choice. Switching tenant in one tab would
  silently change which tenant the other tab's next action applies to.
- **Global users act as an admin of the tenant they view.** This matches "see
  the interface as though they were in that tenant" word for word. Rejected: a
  global viewer would gain the right to change another tenant, and the audit
  log would no longer show who really acted.
- **Delete a tenant together with its agents.** This takes one step instead of
  two. Rejected: deleting an agent also removes its key from the server's ZAP
  handler, so deleting a whole fleet by mistake would cut it off. Deleting the
  agents first makes that a separate, deliberate step.

## Consequences

- This record was written before the code that follows it. Until that code is
  in, the server works as described in `docs/authorization.md`.
- Every route checks the tenant as well as the caller's level.
  `api_authorization_matrix.rs` gains three cases for each route: same tenant,
  other tenant, and global tenant viewing another tenant. Those cases are where
  a leak between tenants would show up.
- Switching tenant in the dashboard resets its state: polling, filters and the
  open view. Nothing from one tenant stays on screen in another.
- Apart from Control Panel, no page in the dashboard mixes agents from several
  tenants. A global user sees each tenant as that tenant does.
- Revisit the single database if a tenant ever needs its data held apart, for
  example because a customer contract requires it.
