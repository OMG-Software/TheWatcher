# Dashboard

The dashboard is a React + TypeScript + Vite app under `dashboard/`.

## Role

The dashboard is the operator UI. It talks only to the server REST API; it does
not connect to agents.

Current capabilities:

- login/logout with database-backed sessions (the session cookie is `Secure`, so
  the dashboard must be served over HTTPS, or from `localhost`, for login to
  persist). A login with a password meant only for the first sign-in (the one
  generated at installation, or an older release's published default) asks for
  a new password twice and signs in with it; the server opens no session for
  the first one
  ([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md));
- monitoring view of agent health and latest metrics;
- approved-agent-only monitoring;
- pending enrollment approval/rejection on the Agents page;
- hostname-based alert notifications, alert acknowledgement (with a note) and
  archive workflow;
- custom Views, Silences, Maintenance windows and Settings pages;
- sign-in with an email address, and access by tenant and level (`viewer`,
  `operator`, `admin`): a user sees only their own tenant's agents and
  records ([Authorization](authorization.md));
- a tenant picker for users of the global tenant, who work in any tenant at
  their own level, and Control Panel for global admins: tenants, and every
  agent and user on the server
  ([ADR-0018](adr/0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md));
- per-agent collector configuration for poll interval, process limit, CPU,
  memory, disk, network, process watches, consecutive-reading counts,
  heartbeat interval, log watches, and markdown runbooks;
- enter or resume maintenance mode for one agent;
- restart collectors;
- request immediate status;
- delete approved agent records.

## Source Layout

```text
dashboard/src/main.tsx          entry point: mounts <App/>
dashboard/src/App.tsx           app shell: session gate, the tenant worked in, summary cards, page routing
dashboard/src/pages/            one file per page (Monitoring, Views, Agents, Alerts,
                                Silences, Maintenance, Users, Groups, Runbooks, Settings,
                                Login, Control Panel)
dashboard/src/components/       shared components and modals (TopBar and TenantPicker, Modal,
                                ActionButton, StatusDot, AgentConfigModal, AcknowledgeModal,
                                RunbookModal, ...)
dashboard/src/hooks/            usePolling, useDashboardData, useRunAction, useSession, useActiveView
dashboard/src/testing/          fake REST server and native-dialog model for UI tests
dashboard/src/permissions.ts    level helpers: canOperate, canManageUsers, canViewSettings, ...
dashboard/src/groupMembership.ts  the Groups tab's panels and the removals it does not offer
dashboard/src/api.ts            REST client
dashboard/src/models.ts         API row types
dashboard/src/status.ts         health classification and view models
dashboard/src/uiLogic.ts        navigation, labels and markdown helpers
dashboard/src/styles.css        all styling
```

The session's level, and whether its tenant is the global one, decide which
controls are shown (the server enforces every permission). The pages get the
session as `sessionInTenant(session, tenantId)` gives it for the tenant shown:
a global user keeps their level in another tenant, but `global` is false
there, so Control Panel's controls are not offered inside it.

| Helper | True for |
| --- | --- |
| `canSwitchTenant(session)` | users of the global tenant: they get the tenant picker |
| `canUseControlPanel(session)` | admins of the global tenant |
| `canOperate(level)` | operators and admins |
| `canManageUsers(level)`, `canDeleteAgents(level)`, `canChangeLogMonitors(level)`, `canWriteGenericRunbooks(level)` | admins (`canManageUsers` also opens the Groups tab) |
| `canViewSettings(session)` | operators and admins, in whichever tenant is shown |
| `canEditWebhooks(session)` | admins, in whichever tenant is shown |
| `canManageAccount(level, user)` | admins, for any user of the tenant but the built-in one |
| `canChangePassword(level, sessionUserId, userId)` (`passwordForm.ts`) | admins, or the user themselves (the server's rule) |

## Linting

```powershell
cd dashboard
npm.cmd run lint
```

ESLint (flat config, `typescript-eslint`, `eslint-plugin-react-hooks`) runs in
CI in the `dashboard` job together with `npm run build`, `npm test` and
`npm audit --omit=dev`. CI installs with `npm ci --ignore-scripts`, so no
package's install lifecycle script runs; a new dependency that only works
after its `postinstall` script will fail CI. The footer shows the dashboard version, injected from
`dashboard/package.json` at build time.

## Development

Install dependencies:

```powershell
cd dashboard
npm.cmd ci
```

Run the dev server:

```powershell
npm.cmd run dev
```

Vite serves the dashboard at `http://127.0.0.1:5173` and proxies `/api` to
`http://127.0.0.1:8080`.

## Build

```powershell
cd dashboard
npm.cmd run build
```

The production bundle is written to `dashboard/dist/`. The server does not
serve this bundle: it only exposes the `/api` REST endpoints. Host `dist/`
separately (for example behind a reverse proxy that also forwards `/api` to the
server; see [Reverse Proxy](reverse-proxy.md)) over HTTPS, because the session
cookie is `Secure`. Set
`VITE_API_BASE_URL` at build time if the API lives on another origin.

## Errors, session expiry and polling

- **API errors.** `api.ts` throws `ApiError` (HTTP `status` plus the server's
  `{"error": "..."}` message, or the status line when there is no body).
  `errorMessage(err, fallback)` turns any caught value into text.
- **Failed actions.** `runAction(key, fn, { inline })` resolves `true`/`false`.
  A failure shows the server's message in a dismissible banner under the
  summary cards, or, with `{ inline: true }`, next to the form or dialog that
  started it via `<ActionError actionKey="...">`. Forms and dialogs clear or
  close only when `runAction` resolves `true`, so input survives a failed save.
  `true` means the mutation itself succeeded: if the refresh afterwards fails,
  that is reported in the page banner ("Saved, but the dashboard could not be
  refreshed"), never as a failed action, so a retry cannot duplicate the change.
  The failure carries a `kind`: `action` (the change failed; the banner reads
  "Action failed: ...") or `refresh` (the change was saved; the banner shows
  only its own "Saved, but ..." message, with no "Action failed" prefix).
  An inline failure needs a form to show it: each `<ActionError>` registers
  itself while it is on screen, and when none is on screen for the failing key
  (the user navigated away or closed the form before the failure arrived, or
  closes it afterwards) the page banner shows the failure instead of dropping
  it. Per-control busy state uses `isBusy(key)`, which the pages receive as
  `isBusy`; a control must never use `busyAction` (only the latest running key)
  to decide whether its own action is still running, or Cancel could close an
  editor whose save is still in flight.
  A dialog or form with a Cancel (acknowledge, agent configuration, password,
  view editor) cannot be dismissed while its request runs, because the failure
  would have nowhere to show, and it drops its own failure when closed, so
  reopening it does not show an old error (`clear(key)` from
  `ActionFailureContext`). Settings disables its form while a save runs, so
  nothing typed meanwhile is lost.
- **Failed loads are not "no data".** If the first load of the required data
  fails, the page is replaced by "Could not load dashboard data" with Retry. If
  a later refresh fails, the old data stays under a "Could not refresh" banner.
  Optional sections (alerts, silences, maintenance windows, users, views,
  pending enrollments, groups) load independently: a 403 means the level may not
  see them (empty); any other failure is flagged and the last good data is kept.
  A failed group list is flagged on the Users page, which names each user's
  groups. A page that loads for itself (runbooks, settings,
  archived alerts) shows "Loading..." until its first request settles, never
  its empty state. The Monitoring detail row loads metric history and log
  matches independently, each with its own error.
  Settings shows an error instead of a form when it cannot load, so defaults can
  never be saved over the real settings.
- **Session expiry.** Any API call that returns 401 (except the login and
  session probes) tells `useSession`, which returns to the login screen with
  "Your session expired" and unmounts the dashboard, which stops all polling.
  Each request remembers the session it started under (a counter in `api.ts`
  that `useSession` advances on every sign-in, expiry and sign-out); a 401 from
  a request that started under an earlier session is ignored, so a slow
  request from a previous session cannot sign out a newer one.
- **Signing out.** The user stays signed in until the server confirms
  (`POST /api/logout`), because the session cookie survives a failed request
  and a reload would restore the session. A 401 answer means the session was
  already gone and counts as signed out. Any other failure keeps the dashboard
  open and shows "Sign out failed, and your session is still active: ..." with
  Try again and Dismiss. The Log out button is disabled while the request runs.
  The login page warns when served over plain HTTP from a non-local host: the
  session cookie is `Secure`, so the browser drops it there.
- **Polling.** `usePolling(fetcher, { intervalMs, enabled })` keeps at most one
  request in flight and skips a tick while one runs. `refresh()` during an
  in-flight request queues exactly one follow-up load, which starts when the
  current one settles (the running one may predate the change that prompted the
  refresh); further `refresh()` calls share that follow-up. Disabling or
  unmounting aborts the in-flight request (its result is ignored even if the
  fetcher did not honour the abort) and drops the queued follow-up. The
  poll pauses while the tab is hidden and refreshes as soon as it is visible
  again. `useDashboardData` polls every 5 s with it. `refresh()` resolves to
  the load error message of a load that started after the call (null on
  success) and never rejects. `runAction` tracks every running action by key: a
  key that is already running is refused (resolves `false`, no request), and
  finishing removes only its own key. `isBusy(key)` tells whether one runs;
  `busyAction` is the most recently started running key, kept for
  compatibility. `runAction` stays busy until the mutation and
  its refresh have both settled, so a control guarded by `busyAction` cannot
  repeat the change while the result loads, and it uses the refresh result to
  report a failed post-action refresh. An optional `merge(next, previous)`
  combines an accepted result with the previous data and never sees a stale
  one; `useDashboardData` uses it to keep the last good value of a failed
  section. `useSession` ignores a slow startup session probe that settles
  after a sign-in or sign-out. After a successful settings save whose reload
  fails, the form keeps the saved values and shows a "Could not refresh
  settings" warning. There is no request timeout in `api.ts`, so a hung request
  keeps its action busy, as a hung mutation always has.
- **Aborting requests.** `usePolling` creates one `AbortController` per request
  and calls the fetcher as `fetcher(signal)`. It aborts the request on cleanup,
  unmount, when polling is disabled and on `reload()`; an abort is never shown
  as an error (an `AbortError` is not a load failure) and a late response is
  still ignored. `api.ts` takes an optional `signal` on the low-level request
  and on the functions the polling callers use (`loadDashboardData` and every
  list it loads, `fetchAlerts`, `fetchSettings`, `fetchRunbooks`); pass it on to
  `fetch`. A fetcher that ignores the signal keeps working. `reload()` is
  `refresh()` for when the request in flight is known to be out of date: it
  aborts it, ignores its result and starts a new request at once (`refresh()`
  instead waits for the running one and queues one follow-up).

## Tests

```powershell
cd dashboard
npm.cmd test
```

The current tests cover health thresholds, alert display enrichment,
worst-status summary counts, missing-metrics behavior, maintenance state, agent
management API calls, views, level helpers, navigation and label logic,
and level-aware user and group membership API calls. Tests are collected from
`src/**/*.test.ts(x)` only; `tsc` never writes into `src`.

UI behaviour tests (`*.test.tsx`) use Vitest with jsdom and React Testing
Library. `src/testing/fakeApi.ts` is a fake REST server: routes are keyed
`"METHOD /path"`, unlisted routes answer an empty list, and `calls` records
requests. Tests are written as GIVEN/WHEN/THEN `describe`/`it` names. They cover
level gating, action and load errors, 401 to login, the polling guard and
hidden-tab pause (fake timers), Settings after a failed load and forms after a
failed save. These dev dependencies install without install scripts
(`npm ci --ignore-scripts`, as CI does).

jsdom has no `showModal()`, `close()` or close requests, so `src/test-setup.ts`
installs a small model of them from `src/testing/dialog.ts`. It treats an Escape
keydown that nothing cancelled as a close request for the topmost modal dialog,
checked after the keydown has been dispatched, as a browser does.
`clickBackdrop()` and `dragOntoBackdrop()` press on the backdrop the way a
browser reports it: on the dialog element, outside its box. The model does not
make the page inert, so Tab behaviour is not tested in jsdom.

## Views

### Monitoring

The Monitoring view shows approved agents only. It joins `/api/agents`,
`/api/metrics`, and `/api/alerts/unacknowledged` by `agent_id`.

The list holds the approved agents of the user's tenant, sorted by name. A
saved view (see Views) narrows it to the view's agents.

The line under each server name is its IP address. An address the agent reported
from a non-loopback interface wins; otherwise it is the address the server saw the
agent connect from (`ip_address` in the API), which behind a NAT or proxy is that
device's address. The Agents and Pending views show it the same way, and "IP unknown"
appears until the agent has connected once.

Columns:

```text
Server | Uptime | Status | Alerts | CPU | Memory | Disk | Network | Proc | Logins | Heartbeat
```

The top counters are:

```text
Healthy | Warning | Degraded | Critical | Maintenance | Offline
```

Component dots show the status the server's status engine last recorded for
each indicator (`cpu`, `memory`, `disk:<mount>`, `network:<interface>`,
`process:<name>`, `logins`), delivered as `indicator_status` on `GET /api/agents`. The
dashboard does not classify the latest sample itself, so a dot turns red only
when alerting has confirmed it (after the configured consecutive readings). The
value and detail text still come from the latest metrics sample. Which disks,
interfaces and processes belong to a component follows the agent's collector
config. A component with nothing monitored, or an indicator the server has not
evaluated yet, is grey and is ignored when the host status is worked out, so it
cannot hold a healthy host in Warning. Disk, Network and Proc are grey on a host
with no monitored disks, interfaces or process watches. The host Status is the
worst of the other component statuses (red, amber, yellow, green). Maintenance
turns all component dots blue and the host status blue. An offline host is grey
and labelled Offline in the row, matching the Offline counter. A connected host
with no evaluated indicator at all is grey ("No Data") and counts as Warning.
Against a server that does not send `indicator_status`, component dots are grey.

Logins is green when no one is logged in and, by default, red when anyone is;
its detail names who, from where. It is grey when logins are not monitored on
the host or its agent cannot tell.

Clicking a row, or its server name (a link, so it opens in a new tab too), opens
the host's page. The arrow before the name expands the row in place.

Each component dot is keyboard focusable and carries its status in words (for
example "CPU: Critical, 96%"), which also opens as a tooltip on focus. Rows
expand with the toggle button next to the server name (`aria-expanded`). An
expanded row loads its metric history and log matches; the three most recently
opened rows then reload every 5 seconds (and pause while the tab is hidden), so
expanding many rows cannot flood the API. Older rows keep their last data and have
a Refresh button. A failed reload keeps the last data and shows the error. A
response that arrives after a row is closed is ignored, and closing the row
aborts its in-flight history and log requests (`fetchMetricHistory` and
`fetchLogMatches` take an optional `signal` that `usePolling` supplies).
Clicking or pressing a key on a component dot never expands or collapses the row.

A `#view-<id>` filter is dropped, with its hash, once the views have loaded and
the id is not among them (deleted, or not visible to the user). If the views
fail to load, all agents are shown with a notice, and the filter is kept.

The server identity cell shows the hostname and primary non-loopback IP address
when the agent reports one. The Heartbeat dot is the final component dot. It is
green when the server still considers the agent connected, grey when the agent
is offline or has never sent a heartbeat, and blue during maintenance.

Unacknowledged alerts appear between the top counters and the Monitoring table.
Each alert is rendered as its own severity-themed item using the known hostname
as primary text and the agent id as smaller secondary text. Users see the
alerts of their own tenant's agents only.

### Agents

The Agents view starts with the Enrollment token panel for admins, then Pending
Enrollments for operators and admins, then shows Agent Management below it.
Pending enrollments appear to the tenant whose token the agent sent.

The Enrollment token panel shows the tenant's token to its admins, and to
global admins working in that tenant through the tenant picker. The token is
masked until **Show**. **Copy** puts it on the clipboard. **Regenerate** asks
for a confirmation, then replaces the token at once: new agents must use the
new one, and agents already approved keep working. Give the token to the agents
of this tenant as their `ENROLLMENT_TOKEN`
([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)).

Pending enrollment rows show unapproved agents awaiting approval. Approve sends
no body: the agent joins the tenant it enrolled into. Reject marks the
enrollment rejected. Approve/Reject buttons disappear once an
enrollment is decided.

Agent Management handles approved agents:

- saving the Configure modal sends the `config_revision` it opened with; if
  someone else saved the agent in the meantime the server answers 409 and the
  modal shows the message (close and reopen it to load their changes);
- approved agents show command buttons, then Configure, then Delete (Delete is
  shown to admins only; operators do not see it);
- the Configure modal's Log Watches table is read-only below admin, with a
  note saying only an admin can change log watches: they make the agent read
  files, journals and Event Log channels on its host. An operator's save keeps
  them as they were;
- approved agent identity shows the hostname, primary non-loopback IP address,
  and agent id;
- the Configure modal updates heartbeat interval, poll interval, process sample
  limit, per-agent markdown runbook, CPU and memory absolute
  percentage thresholds, fixed disk thresholds, network interface Mbps
  thresholds, process watches, and consecutive-reading counts;
- each Configure field has an info tooltip that describes the setting;
- saving the Configure modal persists the whole collector config and closes the
  modal on success;
- disk rows are shown by mount point/path with device name in brackets;
- disk and network rows stack the enable toggle, thresholds, and anomaly inputs
  vertically for readability;
- network thresholds are combined receive plus transmit megabits per second per
  selected interface;
- with no network config the Network component skips loopback, pseudo and down
  interfaces, and goes red when an interface had 10 or more errors/drops in the
  last sample interval (the agent reports the change per interval, not totals);
- process watches use exact executable names plus an expected process count;
- the Maintenance button opens a dialog with an optional reason (sent exactly as
  typed, empty if left blank) and enters maintenance with no expiry; for an end time use
  the Maintenance page. The button reads Resume while the agent is in
  maintenance, and Resume needs no confirmation. Resume works for an offline
  agent too: maintenance ends at once and the agent is told to resume when it
  is next heard from;
- Delete asks for confirmation in a dialog that names the agent; nothing is sent
  until it is confirmed. The same applies to deleting a user, a view or a
  maintenance window, and to bulk-archiving alerts (the dialog states the count);
- approved agents can restart collectors or request status (there is no
  Disconnect button);
- Restart, Status, Maintenance, Configure and Delete are enabled only for
  operators and admins, and only for approved, non-rejected agents.

### Alerts

The Alerts view lists the active, non-deleted alerts of the current user's
tenant. Operators and admins can acknowledge alerts (with an optional note),
acknowledge and archive them in one step, or archive them; the list supports
agent and status filters, bulk selection, and a Show archived toggle. Archiving
is a soft delete on the server. An empty list reads "No alerts." Show archived
loads its list on its own timer: while the first request is pending the table
shows nothing but the "Loading archived alerts..." banner, and when it fails the
table says "Archived alerts are unavailable." next to the error banner (never
"No alerts."). A successful alert action reloads the archived list at once and
drops an archived request that started before the action, so the table shows
the new state and not an older response. The
Monitoring alert dot is green unless the host has an unacknowledged alert, in
which case it is red. Monitoring alert notifications and Alert rows show the
known hostname as primary text and the agent id as smaller secondary text.
Alert rows can display the agent's markdown runbook. The dashboard reads
alerts 1000 at a time, each page continuing after the last alert of the previous
one with the keyset cursor (`before_created_at`, `before_alert_id`), so alerts
that arrive or are acknowledged while it loads cannot be repeated or skipped.
Bulk acknowledge and archive send the selected ids in sequential batches of at
most 1000 (the server's limit); if a later batch fails, the earlier batches stay
applied and the list refreshes to show them.
The Runbook action opens a modal that renders the agent markdown as headings,
paragraphs, bullet and numbered lists, code blocks, inline `code`, bold, italic,
line breaks and safe links (http, https, mailto; URLs may contain parentheses).
Raw HTML is shown as text, never injected.
When a runbook link matched the alert (see Runbooks), a "Runbook link" opens it in a new tab; that link is only shown for `http` and `https` URLs.

Bulk selection only counts alerts that are on screen: changing a filter drops
hidden alerts from the selection itself (clearing the filter does not bring them
back), and the bulk buttons show and act on the
visible selection. The agent filter also lists agents that only have archived
alerts once Show archived is on. The alert lists are read page by page (1000
alerts per request, newest first, each page continuing after the last alert of
the previous one with the `before_created_at`/`before_alert_id` cursor), so a
list is never cut short.

### Users

The Users view lists the users of the current user's tenant: login (an email
address, or `thewatcher`), level, the names of their groups, and state. Admins
create users with an Email, a Password and a Starting group (`viewer`,
`operator` or `admin`; `viewer` by default), and disable, enable and delete any
user of the tenant but the built-in one. Operators and viewers see the list
read-only. A login already taken, in any tenant and whatever its capitals, is
refused with 409 and shown on the form.

A user's level is the highest of their groups. Admins change who is in which
group in the Groups tab (below). Disabling or deleting the tenant's last
enabled admin is refused with 409.

The Password button opens a change-password form. Every level sees it on its
own row; only an admin sees it on other users' rows, because the API
refuses anyone else with 403. On your own account (any level, including an
admin) the form asks for the Current password as well as the New
password, and Save stays disabled until both are filled in. The form stays open
until the server accepts the change, and a refusal is shown inside the form
with the server's reason. After a wrong current password (403) or a throttle
(429, wait for the time it gives), the new password is kept and the current
one is cleared so you can retry in the form. Two refusals mean your session is
gone, and retrying in the form cannot work:
- 401: your session ended (signed out, revoked, expired, or the account was
  disabled) while the change was in flight. Sign in again before retrying.
- 409: an admin reset your password first. A reset also signs out all of your
  sessions, so sign in again with the password the admin set, then change it.
Both fields are cleared on success or Cancel. While a change is saving, both
fields are locked. Closing the form before the server answers is final: the
answer is discarded, so a refusal does not reopen the form and a late answer
never touches a form opened since. Closing does not cancel a request already
sent, so the change may still have been applied. An admin resetting
another user's password is asked only for the new password.

A self-service change keeps the session that made it and signs out your other
sessions; an admin's reset signs out all of that user's sessions.

Levels, in the user's own tenant:

| Level | Scope |
| --- | --- |
| `admin` | Everything an operator can do, plus users and their groups, deleting agents, generic runbooks and log watches. |
| `operator` | Operational access: agents, enrollment, alerts, silences, maintenance, agent runbooks and views; the tenant's Settings, with webhook URLs masked. |
| `viewer` | Read-only access. |

### Groups

The Groups tab is shown to the tenant's admins, and to global admins working
in the tenant; operators and viewers see each user's groups on the Users page
([ADR-0019](adr/0019-permissions-come-from-three-built-in-groups-in-each-tenant.md)).
It shows one of the tenant's three groups at a time, Viewer first; the buttons
beside the title pick Viewer, Operator or Admin. The left panel lists the
tenant's users who are not in the group and the right panel its members, each
sorted by login with the user's level and whether the account is disabled.

Clicking a user on the left adds them to the group (`POST
/api/groups/:id/members`), and clicking one on the right takes them out
(`DELETE /api/groups/:id/members/:user_id`). Each click changes that one user
with one request, and the panels then show the tenant as the refresh reads it,
so two admins changing the same group at once do not undo each other's
changes. A user being moved is disabled until the refresh is done.

The tab does not offer a removal the server refuses with 409, and says why on
the user's row. Such a row is marked `aria-disabled` rather than disabled, so
it stays in the tab order, and a screen reader reads the reason with it, as it
reads each row's level and whether the account is disabled:

- viewer, when it is the user's only group (add them to another group first,
  or disable the account to end their access);
- the built-in admin `thewatcher`, from admin;
- the tenant's last enabled admin, from admin (a disabled admin can be
  removed).

A member whose only group is operator or admin is marked: removing them puts
them in viewer. A refusal the server still sends, for example because another
admin changed the group meanwhile, is shown in the page's error banner and
moves no one.

Taking yourself out of admin asks first, because you cannot give the rights
back yourself: another admin of the tenant, or a global admin, has to. In the
global tenant the dialog says that you lose global admin, which is Control
Panel and admin rights in every tenant, and that only another global admin can
give it back. Once the server has made the change, the dashboard reads your
session again (`GET /api/session`) and shows what your new level allows; the
Groups tab goes and the dashboard returns to Monitoring. If that read fails or
takes more than ten seconds, the dashboard no longer knows your level, so it
takes the workspace down and says it could not check who is signed in, with
**Retry** and **Sign in**, as after a change of session in another tab. If
the read finds someone else signed in (another tab signed in and this one has
not heard yet), it is handled as that change of session: the workspace goes
down and starts over for whoever is signed in now.

### Host

A host's page (`#host-<agent id>`, so it can be bookmarked) graphs everything
measured on the host: CPU, load average, memory, swap, space used and activity
of each disk, traffic and errors of each interface, copies of each watched
process, logged-in users, and the times it was reporting. Log watches have no
measurement, so they have no graph. Only what is monitored now is drawn, with
at most 64 disks, interfaces and processes each. A disk or interface shows its
whole history; a process has a gap where the agent did not look for it (before
the watch reached it, or while it was off), because agents report other
processes only while they are among the busiest.

One time frame applies to every graph: the last 1, 6 or 24 hours, 7, 30 or 90
days, or Custom, between two times up to 366 days apart. A frame that runs up to
now is read again every 15 seconds to 5 minutes, less often the longer it is.
The choice is kept while going from host to host, until the page is reloaded.

A line is the average of the readings behind each point, and the shaded band
their lowest and highest. A line breaks where the host sent nothing. The dashed
lines are the limits set in Configure; a limit far above the readings is left
off the graph so that it does not flatten them. Under each graph are the
average, the value 95% of readings stay below, the lowest, the highest and the
latest reading: what is normal for this host, to set its limits from. Pointing
at a graph, or focusing it and using the arrow keys, Home and End, reads one
point, and Table shows them all as numbers.

The page says so when readings are missing at the start of the time frame
(metrics are kept for `metrics_retention_days`), and when the frame is so long
that not every reading is used.

### Views

The Views page lists the views the current user can see, their own and their
tenant's public ones, with name, owner (login), agent count, Public/Private
flag and creation date. Open applies the view as a filter on the Monitoring
page (the URL hash becomes `#view-<id>`, so it can be bookmarked). Operators
and admins create views (name, agents, and a "Public (whole tenant)" flag).
Edit and Delete are shown to a view's owner, whatever their level, and to every
operator and admin for a public view. A viewer can own a view made while they
were an operator; when they edit it while it is private, "Public (whole
tenant)" is disabled, with a tip saying only an operator or admin can make a
view public. A view names only the tenant's agents.
A `#view-<id>` bookmark to a view that no longer exists, or that the user cannot
open, is dropped with a notice instead of filtering the page to nothing. The
full policy is in [authorization.md](authorization.md).

### Silences

Visible to operators and admins. A silence suppresses alerts for one agent (or
all of the tenant's agents) and one indicator (or all indicators) for a
number of hours, with a reason. The table lists agent, indicator, reason,
expiry and creator; operators can delete a silence.

The Indicator picker is filled from `GET /api/indicators`, the list of indicator
kinds the server raises alerts on (`cpu`, `memory`, `disk`, `network`,
`process`, `logins`, `Heartbeat`), so it cannot drift from real alerts. Real alert
indicators are `cpu`, `memory`, `disk:<mount point>`, `network:<interface>`,
`process:<name>`, `logins` and `Heartbeat`. A silence on a kind (`disk`) covers every
indicator of that kind (`disk:/`, `disk:/data`); the optional mount point,
interface or process field narrows it to one (`disk:/data`). Rules saved by older
dashboards under `heartbeat` or `processes` still match.

### Runbooks

Visible to operators and admins. A runbook link attaches a documentation URL to
an indicator and status (`yellow`, `amber` or `red`). Admins add generic
links (agent "All agents", for every agent of the tenant); operators add links
for one agent, so in a tenant with no approved agent an operator's form is
disabled and says why.
The indicator may be an exact name (`disk:/`), a kind (`disk`) or `*`.

When an alert is raised its link is chosen by this precedence, first match wins:

1. this agent's link for the exact indicator
2. this agent's link for the indicator kind
3. this agent's `*` link
4. a generic link of the agent's tenant for the exact indicator
5. a generic link of the agent's tenant for the kind
6. the tenant's generic `*` link

An agent's own link therefore always beats a generic one, and another tenant's
links are never used. The link is stored on
the alert (`runbook_url`). Independently, the agent's markdown runbook (edited in
the Configure modal, `POST /api/agents/:id/runbook`, operators of the agent's
tenant) is returned as `runbook_markdown` on alerts and in webhook payloads.
The legacy global `runbooks` table is kept as the store for these links: it
already holds the indicator/status/URL data the issue asks for, existing rows
keep working unchanged, and per-agent rows use its `agent_id` column.
The kind step applies only to the built-in kinds (`cpu`, `memory`, `disk`,
`network`, `process`, `logins`, `Heartbeat`): a custom log indicator `Auth` does not match
`Auth:Failure`. A stored URL that fails validation is skipped and the next match
is used. Offline (`Heartbeat`) and log-match alerts get their link the same way.
URLs are parsed, not just prefix-checked: the scheme must be `http` or `https`
(plain http is allowed because internal wikis often use it and the server never
fetches the URL), followed by `//` and a host (name, IPv4 or `[IPv6]`) with an
optional port of 1-65535, no `user:pass@`, no whitespace or control characters,
at most 2048 bytes. `javascript:`, `data:` and other schemes are rejected.

### Maintenance

Visible to operators and admins. Schedules a maintenance window for one agent
(or all of the tenant's agents) from a start date and time for a number
of hours, with a reason. The table lists agent, start, end, reason and creator;
operators can delete a window. Times are entered and shown in the browser's
local time zone.

### Settings

Visible to the operators and admins of the tenant shown, and to global
operators and admins working in it: the settings are that tenant's own
(ADR-0018), and the page says so. Edits the webhook URL, offline threshold
(seconds), escalation timeout (seconds) and the scheduled digest report
(enabled, daily or weekly schedule, day of week, report webhook URL). Save
Settings persists them; Send Report Now sends the tenant's report
immediately. The retention periods cover the whole server and are in Control
Panel. Save sends only the fields the form edits, so a retention value an
older server still reports is never sent back. The form tracks only the fields the user changed and shows
every other field from the latest server copy, so a reload (or a change another
administrator made) is never overridden by values the user did not touch. The
changed fields stay across a failed save or a failed reload.

Webhook URLs can carry a secret, so only an admin of the tenant (or a global
admin working in it) sees and edits them. A URL the server would never send to
(not plain `http://`, or a loopback, private or other internal host) is
refused with the server's reason
([ADR-0024](adr/0024-every-tenants-webhooks-stay-off-internal-addresses.md)).
An operator sees both URLs masked to scheme and host
(`https://hooks.slack.com/…`), read-only with a short note, and Save Settings
leaves the webhook fields out of the request.

### Tenants and Control Panel

A user of the global tenant has a **tenant picker** left of the sync time in
the top bar. It lists every tenant (a suspended one marked so), with
**Control Panel** first for global admins. Users of any other tenant have no
picker and work in their own tenant only. The list is read again every 15
seconds and with **Refresh dashboard**, so a tenant created elsewhere shows
up; a failed read keeps the last list, and if the list has never loaded a
banner says so, with **Retry**.

Choosing a tenant makes every request of this tab name it in the
`X-TheWatcher-Tenant` header (`setActingTenant` in `api.ts`), and the
dashboard is mounted afresh for it: its data, polling, open dialogs and the
custom view filter (`#view-N`) of the tenant left behind are dropped, and an
answer that arrives late from that tenant is never shown. A banner says which
tenant is being worked in and that changes apply there. The user's own level
applies, and Settings shows that tenant's settings. The choice lives in the
tab's memory only: another tab keeps its own, a reload returns to the user's
own tenant, and any change of session (sign-in, sign-out, expiry) drops it.

The session cookie is shared by every tab, so a sign-in or sign-out in one
tab is told to the others on a `BroadcastChannel` (`thewatcher-session`).
Another tab then takes its workspace down at once, says it is checking who is
signed in, reads `GET /api/session` again and starts over in that user's own
tenant (or on the login page). An action that takes several requests
(acknowledge then archive, a bulk change in batches) captures its tenant and
session when it starts: once the tab knows the session changed, no further
step is sent. Every request made while signed in, and every step of such an
action, names the session it was made under (`X-TheWatcher-Session`), so the
server refuses one that goes out before the tab knows, or in a browser without
`BroadcastChannel`, even when the same user signed in again; the `412` then makes the tab read the session again, as
the channel would have. That read gives up after ten seconds: the tab then
says it could not check who is signed in, with **Retry** and **Sign in**, and
still shows nothing of the old session. A sign-out in this tab that a read
overtakes reads the session again once it is done, so it ends signed out (or
on whoever signed in since). A new tenant's password that arrives while the
session is read waits, and shows once the read finds the user who created the
tenant; another user never sees it. It also waits through an expiry, or a
check given up for the login page, until that user signs in again; signing
out of this tab drops it.
Requests for the session, the tenants and Control Panel never name a tenant.
An action that sends several requests (**Acknowledge & Archive**, the bulk
alert actions and their batches) captures the tenant when it starts
(`captureActingTenant`) and sends every request there, even if the user
switches tenant before it is done. It also captures the session: once the
user signs out, or the session ends and someone signs in, the steps not yet
sent are not sent (`SessionChangedError`), so none goes out as the new
user.

**Control Panel** (global admins) administers the whole server:

- **Retention** sets the server-wide retention periods in days (metrics 1 to
  365; status history, alerts and log matches 1 to 3650). It loads once, not
  with the 15-second poll, so the form does not change while it is edited;
  **Refresh dashboard** reloads it. Save sends only the periods changed, and a
  failed save or reload keeps the edits.

- **New Tenant** takes a name and the first admin's email address. The
  server generates that admin's password; a dialog shows it once, with a
  **Copy** button, and the admin must change it at their first sign-in. The
  dialog belongs to the page around Control Panel and the tenants, so it shows
  as soon as the tenant is created even if the user has opened another tenant
  meanwhile. Each new tenant's password gets its own dialog: one created
  while another's is still on screen waits until that one is closed. A taken name or address is
  refused with the server's reason.
- **Tenants** lists each tenant with its state, agent and user counts and
  creation time. **Open** works in it; **Rename** asks for the new name;
  **Suspend** asks first (its users are signed out and its agents
  disconnected), **Resume** does not. **Delete** is enabled only for a
  suspended tenant with no agents, and asks first. The global tenant is never
  suspended or deleted.
- **Agents** and **Users** list every agent and user on the server with their
  tenant. They are changed where they live: **Open** works in the record's
  tenant, on its Agents or Users page. There are no cross-tenant actions.

The page reloads every 15 seconds, and after each change, which also refreshes
the picker.

## API Contract

[api.md](api.md) is the full reference (levels, bodies, error codes, limits).
The dashboard consumes:

| Endpoint | Purpose |
| --- | --- |
| `POST /api/login` | Create a session from a login (email address) and password. |
| `POST /api/logout` | Delete the current session. |
| `GET /api/session` | Return the current session: login, level, the user's own tenant and whether it is the global tenant. |
| `GET /api/tenants` | The tenants for the picker and Control Panel, with agent and user counts (every tenant for a global user). |
| `POST /api/tenants`, `PUT /api/tenants/:id`, `POST /api/tenants/:id/suspend`, `POST /api/tenants/:id/resume`, `DELETE /api/tenants/:id` | Control Panel's tenant changes; creating answers the first admin's generated password once. |
| `GET /api/control/agents`, `GET /api/control/users` | Every agent and user on the server with its tenant, for Control Panel. |
| `GET /api/control/settings`, `PUT /api/control/settings` | The server's retention periods, for Control Panel. |
| `GET /api/agents` | Approved agent identity, connection, maintenance, settings, timestamps, the `ip_address` the server saw, and `indicator_status` (the status engine's latest status per indicator, the newest row per indicator however long ago it changed, read for all agents in
one query). |
| `GET /api/pending-enrollments` | The tenant's pending enrollment records (with `ip_address`); shown to operators and admins. |
| `GET /api/enrollment-token`, `POST /api/enrollment-token` | The tenant's enrollment token and `created_at` (admins), and regenerating it; shown in the Enrollment token panel. |
| `GET /api/metrics` | Latest metrics snapshot per agent. |
| `GET /api/metrics/:id/series` | One agent's metric history for the host page's graphs (`since`, `until`). |
| `GET /api/groups` | List the tenant's three groups (names for the Users page, and the Groups tab). |
| `POST /api/groups/:id/members`, `DELETE /api/groups/:id/members/:user_id` | Put a user in a group or take them out of one (`addGroupMember`, `removeGroupMember` in `api.ts`): the Groups tab, one user per click. |
| `GET /api/users` | List the tenant's users with their level and group ids. |
| `POST /api/users` | Create a user: `login`, `password` and a starting `group`. |
| `PUT /api/users/:id/disable`, `PUT /api/users/:id/enable`, `DELETE /api/users/:id` | Disable, re-enable or delete a user. |
| `PUT /api/users/:id/password` | Change a password. Own account (any level): body needs `password` and `current_password` (400 if missing, 403 if wrong, 429 when throttled). An admin resetting another user of the tenant sends only `password` (only an admin may reset another user; 403 otherwise). A self-service change keeps the requesting session and revokes the account's others (409 if an admin reset landed first; 401 if the account was disabled or the requesting session ended or expired first, and nothing changes); an admin reset revokes all of the target's sessions and makes the target choose a new password at their next sign-in. |
| `GET /api/alerts` | List active, non-deleted alerts. |
| `GET /api/alerts/unacknowledged` | List active unacknowledged alerts. |
| `POST /api/alerts/:id/ack` | Acknowledge an alert. |
| `DELETE /api/alerts/:id` | Soft-delete an alert. |
| `POST /api/agents/:id/approve` | Approve pending enrollment (no body). |
| `POST /api/agents/:id/reject` | Reject pending enrollment. |
| `DELETE /api/agents/:id` | Delete agent and metrics, and revoke its key; admins only. |
| `POST /api/agents/:id/set_interval` | Legacy endpoint for poll interval update. |
| `POST /api/agents/:id/set_process_limit` | Legacy endpoint for process limit update. |
| `POST /api/agents/:id/thresholds` | Legacy endpoint for old threshold rows. |
| `POST /api/agents/:id/collector_config` | Persist collection interval, heartbeat interval, process limit, runbook, and full collector configuration (log watches: admins only). |
| `POST /api/agents/:id/runbook` | Persist the agent markdown runbook. |
| `POST /api/agents/:id/maintenance` | Enter maintenance with optional reason and expiry. |
| `POST /api/agents/:id/pause` | Queue maintenance pause. |
| `POST /api/agents/:id/resume` | End maintenance and send RESUME, now or when the agent is next heard from. |
| `POST /api/agents/:id/restart_collectors` | Queue collector restart. |
| `POST /api/agents/:id/get_status` | Queue immediate metrics report. |
| `GET /api/views` | List views visible to the current user. |
| `POST /api/views` | Create a private or tenant-wide public view. |
| `GET /api/views/:id` | Read a visible view. |
| `PUT /api/views/:id` | Update a view's name, agents or visibility. |
| `DELETE /api/views/:id` | Delete an editable view. |
| `GET /api/runbooks` | List the tenant's runbook links (generic ones and agent-scoped ones). |
| `POST /api/runbooks` | Create a runbook link (`indicator`, `status`, `url`, `notes`, optional `agent_id`). Generic (no `agent_id`): admins. Agent-scoped: operators (403 another tenant's agent, 404 unknown agent, 400 invalid URL). |
| `DELETE /api/runbooks/:id` | Delete a runbook link; same permissions as creating it. 404 when it does not exist. |
| `GET /api/indicators` | List the indicator kinds alerts are raised on: `name`, `label`, `qualifier`. |

Agent rows include:

```text
agent_id
hostname
platform
curve_public_key_z85
approved
rejected
connected
maintenance
maintenance_reason
maintenance_until
collection_interval
heartbeat_interval
process_limit
runbook_markdown
collector_config
thresholds
first_seen
last_seen
```

Metric rows include:

```text
agent_id
timestamp_ms
metrics
```

`metrics` is the JSON form of `common/metrics.hpp::SystemMetrics`.

## State Rules

- Pending agents receive `approved=false` until an operator approves them.
- Approved enrollment responses include the server public key and pinned
  fingerprint the agent persists before connecting to the data socket.
- Rejected agents receive an enrollment rejection on the next attempt.
- CPU and memory use absolute per-agent percentage thresholds. Defaults are
  warning 80, degraded 90, critical 95.
- Disk checks are per fixed disk. Empty disk config means monitor all reported
  fixed disks with default thresholds.
- Network checks are per selected interface using combined receive plus transmit
  megabits per second. Defaults are warning 100, degraded 200, critical 300.
- Process checks use exact executable names and expected counts. Fewer running
  instances than expected escalates yellow, amber, then red across configured
  consecutive failed readings.
- Temperature collection is no longer evaluated by the dashboard or status
  engine. Historical temperature fields can still decode from old metrics.
- Worsening numeric collector transitions are committed only after the
  configured number of consecutive readings. Recovery resets pending counts.
- `connected` becomes true after inbound agent traffic.
- `connected` becomes false after successful disconnect ACK or after
  `offline_after_seconds` with no inbound frame.
- `maintenance` becomes true from the maintenance action or pause ACK. A pause
  ACK keeps the reason and expiry the maintenance action stored; an agent not
  yet in maintenance gets open-ended maintenance with the reason `command`.
- `maintenance` becomes false when Resume is sent, whether or not the agent is
  connected, and again after a successful resume ACK.
- ACKs for the other commands (interval, process limit, restart collectors,
  status request) leave `maintenance` alone, so an operator's maintenance
  window, reason and expiry survive them. Like any inbound frame, they still
  set `connected` to true.
- Maintenance suppresses and clears active alerts for that host.
- Worsening indicator transitions create alerts. Recoveries are history-only.
- Alert delete is a soft delete; alert history remains in SQLite.
- Runtime settings are persisted on the server and returned to agents after
  each metrics submission via config refresh.

## Changing Dashboard Data

When server API fields change:

1. Update `dashboard/src/models.ts`.
2. Update `dashboard/src/status.ts` if health or grouping changes.
3. Update the matching file under `dashboard/src/pages/` or
   `dashboard/src/components/` if rendering or controls change.
4. Add/update Vitest coverage.
5. Run `npm.cmd run build` and `npm.cmd test`.

## Accessibility

- Every dialog, the Configure modal included, is the shared `Modal`
  (`components/Modal.tsx`): a native `<dialog>` opened with `showModal()` and
  named by its title. The browser puts it in the top layer, draws the
  `::backdrop` and makes the rest of the page inert, so Tab cannot reach the page
  behind it (it can reach the browser's own controls, which is intended). No
  `div` backdrop with a click handler and no `role="dialog"` remain (Sonar
  S6848). Escape, a backdrop click and the close button close it. The Configure
  modal ignores backdrop clicks (`closeOnBackdrop={false}`), so a stray click
  keeps unsaved edits. While a request runs (`dismissible={false}`) none of
  them work.
- `Modal` is controlled: the page renders it to open it and stops rendering it
  to close it. Each way of closing only calls `onClose`, and the dialog stays
  open until the page removes it. If the browser closes it anyway (a second
  Escape with no click in between cannot be cancelled), it opens again. A
  backdrop click counts only when both the press and the release land outside
  the dialog's box, so dragging a text selection out of it does not close it.
- `ConfirmDialog` is the shared confirmation; use it for any destructive action.
  It names the target, closes only when the action succeeded and shows the
  failure otherwise. With `reasonLabel` it also collects an optional reason.
- `InfoTip` is the accessible help tooltip (focusable button, toggles on click,
  Escape closes, linked with `aria-describedby`). Number fields use it for
  their help text.
- Icon-only buttons have an accessible name; action buttons keep their label
  while busy; the active tab has `aria-current="page"`; focus is always visible
  (`:focus-visible`).
- Time is read through `useNow` (state, refreshed every 5 seconds like the
  dashboard poll, so an expiry shows within one poll), never during render.
- A dialog remembers the element that had focus before it opened (read in its
  first render) and returns focus there. It focuses the control marked
  `data-autofocus`, else the first control after the header. Use
  `data-autofocus`, not React's `autoFocus` (Sonar S9379). Escape closes an
  open info tip before it closes the dialog around it.
- A control inside a dialog that handles Escape itself must call
  `preventDefault()` on the keydown, not only `stopPropagation()`. The browser
  turns any Escape keydown that was not cancelled into a close request for the
  dialog.
- The dialog styles are `.modal-panel` (the box, plus `::backdrop`) and
  variants such as `.runbook-modal` and `.config-modal`. `.modal-panel` undoes
  the browser's own dialog box (padding, colour, max size) and keeps 24px clear
  around the dialog.
