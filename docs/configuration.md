# Configuration

This document lists the server and agent config files, default paths, command
line overrides, and every supported option.

## Server Config

The server config is `KEY=VALUE` text (one option per line, `#` for comments),
saved as UTF-8. A file with a byte that is not UTF-8 (one saved in a legacy
code page, say) stops startup with an error that names the file: read with the
byte replaced, a path in it would name a different file.

Default paths:

```text
Windows: C:\ProgramData\TheWatcher\TheWatcherServer.conf
Linux: /etc/thewatcher/TheWatcherServer.conf
```

The server (the Rust `TheWatcherServer`) runs on Linux and Windows only; the
FreeBSD package has the C++ agent and no server.

On Windows the common application data folder comes from the system; if it
cannot be determined the server stops with an error asking for `--config`
instead of guessing a folder that other users might be able to write to.

### Config directory permissions

The config file holds the CURVE secret key and the database path, so the server
checks the directory that contains it, for the default path and for `--config`,
before it reads or writes anything. If the directory does not exist it is
created private (Windows: a protected ACL for SYSTEM, Administrators and the
owner; POSIX: mode `0700`). An existing directory is only checked, never
changed. The server refuses to start (exit code 1) when:

- Windows: the owner is not SYSTEM, Administrators or the user running the
  server, or any other account (Users, Authenticated Users, Everyone, ...) is
  allowed to add files, write, delete or change permissions.
- POSIX: the owner is not root or the user running the server, or the group or
  other users can write to it.

Every existing directory above it, up to the filesystem root, is checked too,
because whoever can rename or replace an ancestor can swap the checked
directory for their own between the check and the open. The server also
refuses (naming the ancestor) when:

- Windows: an ancestor's owner is not SYSTEM, Administrators, TrustedInstaller
  or the user running the server, or any other account is allowed `DELETE`,
  `FILE_DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER` or `GENERIC_ALL` on it.
  Entries that only apply to children (inherit-only) are ignored, and so is
  the right to add files and subfolders that Users have on `C:\` and
  `C:\ProgramData`, which cannot replace an existing directory.
- POSIX: an ancestor is not owned by root or the user running the server, or
  it is group or other writable without the sticky bit (like OpenSSH
  `StrictModes`). A sticky directory such as `/tmp` is accepted.

A config path that goes through a symbolic link (POSIX) or a junction (Windows)
is judged where the link lives, not only where it leads: the path is walked as
given, one component at a time (`..` is the parent of the directory reached so
far). The directory that holds each link, and every directory above it, must
pass the ancestor rules, and the link itself must not be replaceable by other
users: on POSIX a link in a sticky directory must be owned by root or the
user running the server; on Windows the link's own owner and ACL are judged
like an ancestor's (read without following it). Links to links are followed.
The error names the link. For example `--config /tmp/link/TheWatcherServer.conf`
is refused when `/tmp/link` belongs to another user, even if its target is
clean.
Nothing is created until the deepest existing level of the path has passed
these checks, so a link planted by another user cannot make the server create
directories inside its target before refusing. A level is created without
following links, and only a directory the server just created has its mode set
(POSIX: through a descriptor opened with `O_NOFOLLOW`); a link that appears at a
level being created is refused.

On Windows the check fails closed: an allow entry of a kind it cannot read
(for example an object-specific allow entry) makes the directory unsafe, and
deny entries are skipped because they can only remove access. `/etc`,
`/usr/local/etc` and `C:\ProgramData` pass as ancestors on a stock install.
`--uninstall-service` is handled before any of this, so it works with a loose
or missing config directory.

The error names the directory and the reason. To fix it, run the installer
(it sets the right ACL), or on Windows run
`icacls "<dir>" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F`,
or on POSIX `chmod 700 <dir>`, or pass `--config` with a path in a private
directory (a home directory is fine). A server started by hand against a
directory with loose permissions, which worked before, now stops until it is
fixed.

The server uses `--config <path>` when provided. Otherwise it uses the platform
default path. If the file does not exist, the server creates it and generates a
CURVE keypair. Existing config files above 1 MiB, or with any single line above
8 KiB, are rejected before settings are applied.

Example:

```text
BIND_ADDRESS=tcp://*:5555
ENROLLMENT_ADDRESS=tcp://*:5556
API_HOST=0.0.0.0
API_PORT=8080
DB_PATH=thewatcher.db
DB_TYPE=sqlite
POSTGRES_DSN=
OFFLINE_AFTER_SECONDS=60
SERVER_PUBLIC_KEY=<40-character-z85-public-key>
SERVER_SECRET_KEY=<40-character-z85-secret-key>
```

Options:

| Option | Default | Description |
| --- | --- | --- |
| `BIND_ADDRESS` | `tcp://*:5555` | ZeroMQ ROUTER endpoint for approved agents. Agents connect to this endpoint and submit metrics, heartbeats, command ACKs, and config requests. |
| `ENROLLMENT_ADDRESS` | `tcp://*:5556` | ZeroMQ REP endpoint for plaintext enrollment requests. |
| `API_HOST` | `0.0.0.0` | HTTP REST API bind host. |
| `API_PORT` | `8080` | HTTP REST API port consumed by the dashboard. Must be a number from 1 to 65535. |
| `DB_PATH` | `thewatcher.db` | SQLite database path when `DB_TYPE` is `sqlite`. Relative paths resolve beside the active server config file so server restarts from different working directories keep using the same database. |
| `DB_TYPE` | `sqlite` | Storage backend: `sqlite` (default) or `postgres`. `postgres` needs a server binary built with PostgreSQL support (the `postgres` cargo feature, which links libpq; the Linux packages have it, the Windows installer does not, and `TheWatcherServer --version` says whether a binary does; see [Build Environment](build-environment.md#postgresql-support-in-the-server)); a binary built without it stops at startup with `Unsupported db_type: postgres`. Any other value is a config error at startup (`must be 'sqlite' or 'postgres'`), and `postgres` with an empty `POSTGRES_DSN` is too. |
| `POSTGRES_DSN` | empty | libpq connection string (`host=... port=... dbname=... user=... password=... sslmode=require`) or `postgresql://` URI, used when `DB_TYPE` is `postgres`. The store uses the schema selected by `options=-csearch_path=NAME` (default `public`), creates its tables on first start, and reconnects after a dropped connection. Add `connect_timeout=5`. It usually holds a password, so keep the config file owner-only like `SERVER_SECRET_KEY`; the password is redacted wherever the DSN is logged. The server always runs its PostgreSQL work at READ COMMITTED: a `default_transaction_isolation` set in the DSN `options` or on the role or database is overridden for its connections. Ignored when `DB_TYPE` is `sqlite`. |
| `OFFLINE_AFTER_SECONDS` | `60` | Default offline timeout, for every tenant that has not saved its own `offline_after_seconds`. Approved connected agents are marked disconnected when `last_seen` is older than the effective timeout `max(base, 3 x the agent's heartbeat interval)`, where base is the `offline_after_seconds` runtime setting if saved in the dashboard, else this value. Must be a number from 0 to 604800; negative values are rejected. `0` disables automatic offline marking (a warning is logged at startup), unless a positive `offline_after_seconds` is saved in the dashboard, which then takes over. |
| `SERVER_PUBLIC_KEY` | generated | Server CURVE public key. Approved enrollment responses include this key and its fingerprint so agents can learn and pin it. |
| `SERVER_SECRET_KEY` | generated | Server CURVE secret key. Keep this private. |
| `ENROLLMENT_TOKEN` | retired | No longer a server setting. Each tenant has its own enrollment token in the database ([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)): an admin sees it on the dashboard's Agents page, and `TheWatcherServer --print-enrollment-token` prints the global tenant's. A config that still sets this key loads, with a warning, and the value is ignored. |
| `LOG_LEVEL` | `info` | Minimum level written to the log file: `trace`, `debug`, `info`, `notice`, `warning`, `error`, `critical` or `off` (case-insensitive). The console stays at `info` unless this is set higher. Overridden by `--log-level`. An invalid value stops startup. |
| `LOG_MAX_SIZE_MB` | `10` | Size at which the log file is rotated. `0` disables rotation. |
| `LOG_MAX_FILES` | `5` | Rotated backups kept (`<log>.1` newest to `<log>.N`). `0` keeps none: the file is emptied at the size limit. |
| `TRUSTED_PROXIES` | empty | Comma-separated list of reverse-proxy addresses or CIDR ranges (for example `127.0.0.1,10.0.0.0/8,::1`) whose `X-Real-IP` / `X-Forwarded-For` headers the API trusts when attributing login attempts for throttling. Entries are parsed strictly; invalid entries are skipped with a warning. Empty (the default) trusts no proxy, so those headers are ignored and the TCP peer address is used. For a request from a trusted proxy, a single `X-Real-IP` value wins (your proxy must set or overwrite it, for example nginx `proxy_set_header X-Real-IP $remote_addr;`); otherwise all `X-Forwarded-For` lines are joined and read right to left, and the first address that is not itself a trusted proxy is the client. A trusted range only matches peers of its own address family. A forwarded header that is present but empty, contains an empty entry, or is not a valid IP address is counted in a separate `unknown-client` bucket, never against the proxy address, so one malformed request cannot lock out other users. Omitted from the saved file when empty. |

If `server_public_key` is empty, the server does not enable CURVE on the data
socket. The default generated config enables CURVE.

`SERVER_PUBLIC_KEY` and `SERVER_SECRET_KEY` must be set together, each a
40-character z85 key, and the public key must belong to the secret key; a
half-set or mismatched pair fails startup instead of silently running without
encryption.

### Validation

The config is checked when it loads. A bad value stops startup with an error
that names the key and the line, for example `API_PORT: not a number (line 4)`
or `API_PORT: must be between 1 and 65535 (line 4)`. Cross-key problems name
the keys involved (`POSTGRES_DSN: required when DB_TYPE=postgres`).

A key the server does not know (usually a typo such as `OFFLNE_AFTER_SECONDS`)
is ignored with a warning in the log that names the key and line. It does not
stop startup, so a config written for a newer release still loads after a
downgrade; check the log after editing the file.

When the server writes its config (first run, or after a change), it writes to
a uniquely named temporary file in the same directory that is created
owner-only (`0600` on POSIX) and then renames it over the config, so an
interrupted write never truncates the previous config and the secret key is
never readable by other users. A missing config directory is created
owner-only (`0700`); a directory that already exists is left unchanged. On
Windows the temporary file is created exclusively with its own protected ACL
(SYSTEM, Administrators and the file's owner only), so it does not depend on
the directory ACL. It is then swapped in with
`MoveFileExW(MOVEFILE_REPLACE_EXISTING)`, which keeps that ACL.

## Server Database Settings

The server keeps runtime settings in the database, changed through the API and
the dashboard. Each tenant has its own in table `tenant_settings`
(ADR-0018), changed by its operators and admins on the dashboard's Settings
page (`/api/settings`):

| Key | Default | Description |
| --- | --- | --- |
| `offline_after_seconds` | `OFFLINE_AFTER_SECONDS` (60) | The tenant's base offline timeout in seconds (10-86400). The effective timeout for an agent is `max(this, 3 x heartbeat_interval)`. A tenant that has saved none uses the server config's `OFFLINE_AFTER_SECONDS`. |
| `escalation_timeout_seconds` | `3600` | The tenant's open alerts older than this are escalated (60-604800). |
| `notifications.webhook_url` | empty | Optional HTTP webhook URL. The server posts alert JSON when an alert of one of the tenant's agents is generated. `http://` URLs are supported by the current build. Localhost, private, link-local, multicast, documentation, benchmark, IETF protocol assignment (`192.0.0.0/24`), Teredo (`2001::/32`), malformed authority, userinfo, and invalid-port targets are refused when the URL is saved and again before sending. A host name is reached only through the addresses it resolves to outside those ranges; one that resolves only to restricted addresses is not sent to, and a warning names it ([ADR-0015](adr/0015-webhooks-never-reach-restricted-addresses-by-name.md), [ADR-0024](adr/0024-every-tenants-webhooks-stay-off-internal-addresses.md)). Delivery runs on a background worker with a 2 second timeout and up to 3 attempts; only a 2xx response counts as delivered. Only an admin of the tenant (or a global admin acting in it) can read or change this URL and `reports.webhook_url` through the API; operators see them masked (`http://host/…`). |
| `reports.enabled`, `reports.webhook_url`, `reports.schedule`, `reports.hour`, `reports.day_of_week`, `reports.last_sent_ms` | disabled | The tenant's scheduled fleet digest, covering its own agents. See [Scheduled reports](architecture.md#scheduled-reports). |

The retention periods cover the whole server. They are in table
`server_settings`, changed by global admins in Control Panel
(`/api/control/settings`):

| Key | Default | Description |
| --- | --- | --- |
| `metrics_retention_days` | `30` | Metrics older than this are deleted by the hourly retention job (1-365). |
| `status_history_retention_days` | `90` | Status history older than this is deleted, except the newest row per indicator (1-3650). |
| `alerts_retention_days` | `90` | Acknowledged or deleted alerts older than this are deleted; open alerts are kept. Also applies to expired silences and ended maintenance windows (1-3650). |
| `log_matches_retention_days` | `30` | Log matches older than this are deleted (1-3650). |

## Per-Agent Collector Configuration

Approved agents have a persisted `collector_config` JSON document. The Agents
page exposes it through the Configure button beside the agent name. The
dashboard sends the whole config to:

```text
POST /api/agents/:id/collector_config
```

Payload shape:

```json
{
    "collection_interval": 30,
    "heartbeat_interval": 5,
    "process_limit": 25,
    "runbook_markdown": "# Host runbook\n\nCheck service state first.",
    "collector_config": {
    "cpu": { "warning_percent": 80, "degraded_percent": 90, "critical_percent": 95 },
    "memory": { "warning_percent": 80, "degraded_percent": 90, "critical_percent": 95 },
    "cpu_readings": 1,
    "memory_readings": 1,
    "disk_readings": 1,
    "network_readings": 1,
    "process_readings": 3,
    "disks": [
      {
        "mount_point": "/data",
        "device": "/dev/sdb1",
        "enabled": true,
        "thresholds": { "warning_percent": 80, "degraded_percent": 90, "critical_percent": 95 }
      }
    ],
    "networks": [
      {
        "interface_name": "eth0",
        "enabled": true,
        "thresholds": { "warning_mbps": 100, "degraded_mbps": 200, "critical_mbps": 300 }
      }
    ],
    "processes": [
      { "name": "TheWatcherAgent.exe", "expected_count": 1, "enabled": true }
    ],
    "logins": { "enabled": true, "warning_users": 0, "degraded_users": 0, "critical_users": 1, "readings": 1 },
    "logs": [
      { "source": "file", "path": "/var/log/app.log", "target": "", "pattern": "ERROR", "indicator_name": "app", "severity": "red", "enabled": true },
      { "source": "journal", "path": "", "target": "nginx.service", "pattern": "^\\[err\\]", "indicator_name": "nginx", "severity": "amber", "enabled": true },
      { "source": "eventlog", "path": "", "target": "System", "pattern": "^\\[Error\\] 7031 ", "indicator_name": "services", "severity": "red", "enabled": true }
    ]
  }
}
```

Collector fields:

| Field | Default | Description |
| --- | --- | --- |
| `cpu` | 80/90/95 percent | Absolute CPU usage thresholds. |
| `memory` | 80/90/95 percent | Absolute memory used thresholds. |
| `cpu_readings` | `1` | Consecutive worsening CPU readings required before the worse state is committed. |
| `memory_readings` | `1` | Consecutive worsening memory readings required before the worse state is committed. |
| `disk_readings` | `1` | Consecutive worsening disk readings required before the worse state is committed. |
| `network_readings` | `1` | Consecutive worsening network readings required before the worse state is committed. |
| `process_readings` | `3` | Consecutive missing process readings required to reach red. The first failed reading is yellow, the second is amber, and the third is red when the default is used. |
| `disks` | empty | Per fixed-disk configuration. An empty list means monitor all reported fixed disks with default thresholds. Entries are matched by `mount_point` and displayed as `mount point (device)`. |
| `networks` | empty | Per-interface configuration. An empty list means monitor all reported non-loopback interfaces. On Windows, reported interfaces are limited to IP Helper adapters that match `ipconfig` output; lower-layer filter, bridge, tunnel, and scheduler devices are ignored. Thresholds are combined receive plus transmit megabits per second. |
| `processes` | empty | Exact executable names and expected instance counts. Fewer running instances than `expected_count` escalates process health and the alert message names the missing process. |
| `logins` | on, critical at 1 user | The logged-in users monitor. `warning_users`, `degraded_users` and `critical_users` are the number of different users logged in at once that raises each status (0-10000); `0` turns that status off, and those that are on must rise in that order. `readings` is how many readings in a row a login must last before it counts (1-1000). `enabled: false` turns the light grey and raises no alert; the agent still reports who is logged in. |
| `logs` | empty | Log monitors; only an admin of the agent's tenant may change them. `source` is `file` (the default when absent), `journal` or `eventlog`. A file monitor names its file in `path` and leaves `target` empty; a journal or Event Log monitor names its systemd unit or channel in `target` and leaves `path` empty (`400` otherwise). Each has a `pattern` (1-256 characters, see [Agent Config](#agent-config)), an `indicator_name` (1-64 characters, and not the name of a built-in indicator such as `cpu`, `disk:/` or `Heartbeat`, whose alerts it would be mistaken for), a `severity` (`yellow`, `amber` or `red`) and `enabled`. The agent reads only what its local allowlists name ([Agent Config](#agent-config)). |

`heartbeat_interval` is the per-agent heartbeat cadence in seconds. It is
validated independently from `collection_interval`; valid values are 1 through
60, and the default is 5. `runbook_markdown` stores the
agent-specific markdown runbook edited from the Configure modal and rendered in
the Alerts page Runbook modal.

Thresholds must be ordered `warning < degraded < critical`. Percent thresholds
must be no higher than 100 for the critical level. Consecutive-reading counters
reset when the collector recovers or when a different worse state is observed.

Status colors:

| Color | Meaning |
| --- | --- |
| Green | Healthy |
| Yellow | Warning |
| Amber | Degraded |
| Red | Critical or failure |
| Grey | No data. Entering Grey (for example a NaN reading) never raises an alert. |
| Blue | Maintenance. Entering Blue never raises an alert, and the first real reading after maintenance alerts normally. |

## Authentication And RBAC

A new database (SQLite or PostgreSQL) gets one tenant, the global tenant, with
its three groups, and one account in it:

```text
login:  thewatcher
tenant: Global
group:  admin
```

The server starts only from an empty database or one this release made: a
database from a release before 0.13.0 is refused at start with a message that
says so, and is left untouched
([ADR-0023](adr/0023-the-multi-tenant-release-starts-from-an-empty-database.md)).
Point `DB_PATH` at a new file, or `POSTGRES_DSN` at an empty schema, and enroll
the agents again.

Its password is generated for that database and never published
([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)):
24 characters in six groups of four, 120 random bits. It lives in
`initial-admin-password.txt` beside the config, readable by the config's owner
only, like the config itself:

- **Who writes it.** `--init-config` writes a new one beside a new server config
  whose database does not exist yet, for the installer to show
  ([Creating the first config](#creating-the-first-config)). A server that
  creates its database and finds no such file writes one itself. Either way the
  log names the file, never the password.
- **A file that is there is used**, so a password can be chosen by writing it
  there before the first start: one line, at most 256 bytes, and not the
  published default `look_at_me`. Whitespace around it (spaces, tabs, the line
  break) is ignored, so the password is the line without it and cannot start or
  end with a space; write the password alone on the line. A file that does not hold a usable
  password stops a server that is creating its database, with an error that
  names the file; delete it to have a new one generated.
- **It opens no session.** The first sign-in with it is answered `403` with
  `password_change_required` and asks for a new password, which then signs in.
- **It is deleted once it has been changed**, by that sign-in. At startup the
  server also deletes a file whose password is not the one the built-in admin
  still has, and any `initial-admin-password.txt.tmp.*` file older than a
  minute that a write of the file left when it was stopped part way.

The published default password of earlier releases, `look_at_me`, cannot be
chosen as any account's password, and opens no session for an account that
somehow has it: the first sign-in with it asks for a new one
([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)).

Passwords are stored as libsodium password hashes, not plaintext. Sessions are
stored in the database (SQLite or PostgreSQL) as the SHA-256 of the session
token, never the token itself, and the token is returned to the browser as an
HTTP-only `tw_session` cookie. Changing your own password requires the
current password (`current_password`); an admin resetting the password of
another user of their tenant does not.
Unsafe authenticated API requests that include an `Origin` or `Referer` header
must match the API scheme, host, and effective port, or come from a loopback
dashboard origin talking to a loopback API. `X-Forwarded-Proto` is used when the
API is behind an HTTPS reverse proxy. Other cross-origin browser writes are
rejected with HTTP 403. Allowed dashboard origins receive credentialed CORS
response headers so local dashboard/API port splits work without weakening
arbitrary cross-site writes. API responses also send baseline browser hardening
headers including `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Cache-Control: no-store`, and a restrictive Content Security Policy.

### Tenants, groups and levels

Every user belongs to one tenant and sees only that tenant's agents, alerts,
silences, maintenance windows, runbooks, views and users
([ADR-0018](adr/0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)).
Each tenant keeps its own alert webhook, scheduled reports and timeouts; the
retention settings are server-wide and only a global admin changes them. In this
release every enrolled agent joins the global tenant.

Each tenant has three built-in groups, and a user's level is the highest of
their groups
([ADR-0019](adr/0019-permissions-come-from-three-built-in-groups-in-each-tenant.md)):

| Group | Permissions in the tenant |
| --- | --- |
| `admin` | Everything an operator can do, plus users and their group membership, deleting agents, generic runbooks, log monitors and the tenant's webhook URLs. |
| `operator` | Agents (commands, settings, thresholds, collector configuration, approving enrollments), alerts, silences, maintenance windows, agent runbooks and views, and the tenant's settings, with webhook URLs masked. |
| `viewer` | Read-only access to the tenant's agents, alerts, metrics, views and users. |

A user is always in at least one group: a user taken out of their last group
is put in `viewer`. Each tenant keeps at least one enabled admin, and the
built-in `thewatcher` always stays in the global tenant's `admin` group.
Group membership is read on every request, so a change applies to the user's
next request.

Logins are email addresses
([ADR-0020](adr/0020-users-sign-in-with-an-email-address.md)), at most 254
bytes, found without regard to capitals and unique on the whole server: one
address is one account, in one tenant. The built-in `thewatcher` is the one
login that is not an email address.

A `*` silence or maintenance window, and a generic runbook, cover the agents of
the tenant that created them only. A view is private to its owner, or, when
public, shared with the whole tenant. [API authorization
policy](authorization.md) lists what each level may call.

## Agent Config

The agent config is `KEY=VALUE` text (one option per line, `#` for comments),
saved as UTF-8; the Rust agent refuses a file that is not, as the server does.
JSON agent configs are no longer supported as of 0.3.0; delete any old
`agent.json` and let the agent create `TheWatcherAgent.conf` on first run.

Default paths:

```text
Windows foreground user: %APPDATA%\TheWatcher\TheWatcherAgent.conf
Windows recommended service path: C:\ProgramData\TheWatcher\TheWatcherAgent.conf
Linux/BSD: ~/.config/thewatcher/TheWatcherAgent.conf
```

Use `--config <path>` for services and repeatable deployments. If the file does
not exist, the agent creates it and generates an agent id plus CURVE keypair.
Existing config files above 1 MiB, or with any single line above 8 KiB, are
rejected before settings are applied.

Minimal example:

```text
THEWATCHER_SERVER=monitor.example.internal
```

Full example:

```text
THEWATCHER_SERVER=monitor.example.internal
SERVER_ADDRESS=tcp://monitor.example.internal:5555
ENROLLMENT_ADDRESS=tcp://monitor.example.internal:5556
SERVER_PUBLIC_KEY=<40-character-z85-server-public-key>
SERVER_PUBLIC_KEY_FINGERPRINT=<64-character-hex-fingerprint>
AGENT_ID=<generated-agent-id>
AGENT_PUBLIC_KEY=<40-character-z85-agent-public-key>
AGENT_SECRET_KEY=<40-character-z85-agent-secret-key>
COLLECTION_INTERVAL=30
HEARTBEAT_INTERVAL=5
PROCESS_LIMIT=25
```

Options:

| Option | Default | Description |
| --- | --- | --- |
| `THEWATCHER_SERVER` | `127.0.0.1` derived defaults | Hostname or IP of the server; an IPv6 address must be bracketed (`[2001:db8::1]` or `[2001:db8::1]:5555`, a port is ignored), and an unbracketed one is rejected at load. The agent derives `tcp://<host>:5555` for data and `tcp://<host>:5556` for enrollment. |
| `SERVER_ADDRESS` | `tcp://127.0.0.1:5555` | Explicit data endpoint. Overrides the endpoint derived from `THEWATCHER_SERVER`. |
| `ENROLLMENT_ADDRESS` | `tcp://127.0.0.1:5556` | Explicit enrollment endpoint. Overrides the endpoint derived from `THEWATCHER_SERVER`. |
| `SERVER_PUBLIC_KEY` | empty | Server CURVE public key. Normal first enrollment learns this from the approved enrollment response. Set it manually only when pre-pinning a known server key or using `--server-key`. Once set it is a pin: an enrollment reply presenting a different key is rejected. |
| `SERVER_PUBLIC_KEY_FINGERPRINT` | empty | BLAKE2b-256 hex fingerprint of `SERVER_PUBLIC_KEY`. The agent writes this after approval and rejects future approved enrollment responses whose fingerprint does not match. |
| `ALLOW_INSECURE` | `0` | Explicit opt-in to connect without CURVE. When `0` (default), an approved enrollment reply without a server key pin is a hard error — the agent never silently runs an unencrypted data plane. |
| `ENROLLMENT_TOKEN` | empty | The enrollment token of the tenant the agent joins. An admin of that tenant sees it on the dashboard's Agents page. Always needed: the server refuses a new agent that sends no token, an unknown one or the token of a suspended tenant. An agent that is already approved is not affected by a regenerated token. |
| `AGENT_ID` | generated UUID | Stable agent identity used for enrollment, data-plane frames, and dashboard rows. Valid characters are letters, digits, `.`, `_`, and `-` (max 64). |
| `AGENT_PUBLIC_KEY` | generated | Agent CURVE public key sent during enrollment and approved by the server. |
| `AGENT_SECRET_KEY` | generated | Agent CURVE secret key. Keep this private. |
| `COLLECTION_INTERVAL` | `30` | Seconds between periodic metrics submissions; valid values are 1 through 3600. The server can update this through the dashboard. |
| `HEARTBEAT_INTERVAL` | `5` | Seconds between heartbeat frames. The server can update this through the dashboard; valid values are 1 through 60. |
| `PROCESS_LIMIT` | `25` | Number of top processes collected by the process collector; valid values are 1 through 1000. The server can update this through the dashboard. |
| `LOG_LEVEL` | `info` | Minimum level written to the log file: `trace`, `debug`, `info`, `notice`, `warning`, `error`, `critical` or `off` (case-insensitive). The console stays at `info` unless this is set higher. Overridden by `--log-level`. An invalid value stops startup. |
| `LOG_MAX_SIZE_MB` | `10` | Size at which the log file is rotated. `0` disables rotation. |
| `LOG_MAX_FILES` | `5` | Rotated backups kept (`<log>.1` newest to `<log>.N`). `0` keeps none: the file is emptied at the size limit. |

The agent refuses to start when `COLLECTION_INTERVAL`, `HEARTBEAT_INTERVAL` or
`PROCESS_LIMIT` is not an integer or is outside its range, with a message such
as `HEARTBEAT_INTERVAL must be between 1 and 60`. The same ranges apply to
`CONFIG_UPDATE` and to the `SET_INTERVAL` and `SET_PROCESS_LIMIT` commands: an
out-of-range `CONFIG_UPDATE` is rejected as a whole and the previous settings
stay in force, and an out-of-range command is acknowledged as failed. The
server REST API enforces the same ranges (`400` otherwise).

The log monitor additionally respects three environment variables, one for
each place it can read. Each is an allowlist the server cannot change, and
while one is unset, monitors of that kind are disabled entirely: the agent
fails closed rather than reading whatever is chosen on the dashboard.

| Variable | Monitors | Format |
| --- | --- | --- |
| `LOG_ALLOWED_DIRS` | Log files | Directories inside which the configured log paths must resolve, separated by `;` on Windows and `:` elsewhere. |
| `LOG_ALLOWED_JOURNAL_UNITS` | The systemd journal (Linux, Rust agent) | Unit names separated by commas, such as `nginx.service,sshd`. A name without a unit type is a service, as for `journalctl -u`. |
| `LOG_ALLOWED_EVENT_CHANNELS` | Windows Event Log (Rust agent) | Channel names separated by commas, as Event Viewer names them, such as `System,Application,Microsoft-Windows-Sysmon/Operational`. Case does not matter. |

A log monitor pattern is matched against the first 4 KiB of each line only.
A match that lies entirely after the first 4 KiB of a line produces no log
match and no alert, and `$` does not match at that 4 KiB cut. Lines are read
up to 64 KiB, and the reported line is not cut to 4 KiB. A pattern that nests
groups more than 16 levels deep is skipped with a warning. These limits keep
the regex engine's stack use bounded (#140).

The Rust agent (shipped in the Linux packages and the Windows installer)
searches the whole line, up to the same 64 KiB, because its regex engine has
no stack to bound. It also reads some pattern syntax differently from the C++
agent; a pattern it cannot compile is skipped with a warning. See
[Rust agent](rust-agent.md#log-monitoring).

Patterns that can backtrack exponentially are rejected (#169): the server
answers 400 when a collector config is saved with one, and the agent skips it
with a warning. Refused are back-references (`\1`, `\k`); a repeated group
that contains a quantifier or an alternation (`(a+)+`, `(\w+\s?)*`,
`(a|aa)*`); overlapping unbounded quantifiers back to back (`.*.*`, `a*a*`),
also when only a group, an optional atom, an anchor or a look-ahead stands
between them (`(.*)(.*)`, `.*x?.*`, `.*\b.*`, `.*(?=x).*`); and more than three unbounded quantifiers (`*`, `+`, `{n,}`) in one pattern.
Ordinary patterns such as `ERROR.*disk.*full`, `(ERROR|WARN) disk` and
`\d{4}-\d{2}` are accepted.

Each indicator tails its file independently. A monitor starts at the end of an
existing file, so enabling it does not report old lines; a file that is created
later is read from its first byte. A line is matched once it ends with a
newline (a trailing `\r` is dropped, so CRLF logs work with `$`). If the file
is replaced, deleted and recreated, or becomes shorter than the read position,
it is read again from the start (#90).

### Journal and Event Log monitors

A log monitor has a source: a file (the default), the journal or the Event
Log. A journal monitor names a systemd unit and reads what `journalctl -u
<unit>` shows: the unit's own messages, its core dumps and what systemd logs
about it (`Started ...`, `Failed with result ...`). An Event Log monitor names
an Admin or Operational channel; Analytic and Debug channels cannot be
watched, because Windows offers no subscription to them. Like a file monitor,
a new monitor starts at the newest entry, so switching one on does not raise
alerts for history.

Each entry is matched as one line, so a pattern can anchor on its first part:

| Source | Line matched | Example |
| --- | --- | --- |
| Journal | `[<priority>] <identifier>: <message>` | `[err] nginx: open() "/srv/x" failed` |
| Event Log | `[<level>] <event id> <provider>: <message>` | `[Error] 7031 Service Control Manager: The Spooler service terminated unexpectedly. ...` |

The journal priority is the syslog name (`emerg`, `alert`, `crit`, `err`,
`warning`, `notice`, `info`, `debug`); an entry without one reads as `info`,
as `journalctl` shows it. The identifier is `SYSLOG_IDENTIFIER`, else the
process name. The Event Log
level is `Critical`, `Error`, `Warning`, `Information` or `Verbose`, and
Security events read `Audit Success` or `Audit Failure`. The message is the
one Event Viewer shows; when Windows cannot format it (the provider's message
file is not installed), the event's XML takes its place. A run of white space
that holds a line break becomes one space, so a multi-line message (most
Security events) reads as one line. `^\[Error\] (7031|7034) ` matches a
crashed service, and `^\[Audit Failure\] 4625 ` a failed logon.

The agent's account must be able to read what it monitors. The Linux agent
needs the `systemd-journal` group (`SupplementaryGroups=systemd-journal` in
the unit; see [Linux installation](linux-installation.md)). It reads the
journal through libsystemd, loaded when the first journal monitor runs; where
there is none (Alpine, many containers), journal monitors are skipped with a
warning ([ADR-0017](adr/0017-the-agent-loads-libsystemd-at-runtime-to-read-the-journal.md)).
The Windows agent runs as LocalSystem, which can read every channel,
including Security: allowlist only the channels whose contents may appear on
the dashboard.

Journal and Event Log monitors need a Rust agent newer than 0.12.0. The C++
agent (FreeBSD) and older agents skip them: the server sends them with an
empty file path, which those agents ignore.

## Agent CLI Overrides

Agent command-line options override loaded config values for that process:

```text
--config <path>
--server <tcp-endpoint>
--enrollment <tcp-endpoint>
--server-key <40-character-z85-key>
--insecure
--log-dir <path>
--log-level <level>
--service
--service-name <name>
--install-service
--uninstall-service
--genkey
--init-config
--server-host <host>
--enrollment-token <token>
--version
--help
```

`--version` prints the agent version and exits. `--log-dir` is the directory of the
log file, which is beside the config without it ([Logging](logging.md#log-locations)).

`--init-config` creates the config and exits; see
[Creating the first config](#creating-the-first-config). `--server-host` and
`--enrollment-token` belong to it and are refused without it.

`--server`, `--enrollment` and `--server-key` are not written to the config
file: when the agent saves its config after enrollment, it keeps the file's
own values for those settings.

`--genkey` prints a new CURVE keypair and exits. `--insecure` is the CLI
equivalent of `ALLOW_INSECURE=1` and must be set explicitly to allow an
enrollment reply without a server key pin.

## Enrollment Key Pinning

Approved enrollment responses include:

```text
server_public_key_z85
server_public_key_fingerprint
```

The fingerprint is a BLAKE2b-256 hex digest of the Z85 server public key. On
first approval, the agent stores both values in `TheWatcherAgent.conf` before
opening the encrypted data socket. On later approvals, an existing
`SERVER_PUBLIC_KEY_FINGERPRINT` is treated as a pinned identity; if the server
returns a different fingerprint, enrollment fails instead of silently trusting a
new key. A configured `SERVER_PUBLIC_KEY` is likewise a pin: an approved reply
presenting a different key is rejected. An approved reply with no key at all
fails enrollment unless the agent runs with `--insecure` / `ALLOW_INSECURE=1`.

## Server CLI Options

```text
--config <path>
--log-dir <path>
--log-level <level>
--service
--service-name <name>
--install-service
--uninstall-service
--genkey
--init-config
--db-path <absolute path>
--print-enrollment-token
--version
--help
```

`--genkey` prints a new CURVE keypair and exits. `--version` prints the server
version and whether PostgreSQL support was compiled in, then exits. `--log-level`
sets the log file level for this process and wins over `LOG_LEVEL` in the config.
`--log-dir` is the directory of the log file, which is beside the config without it
([Logging](logging.md#log-locations)).
`--init-config` creates the config and exits; see
[Creating the first config](#creating-the-first-config). `--db-path` belongs to
it and is refused without it.

`--print-enrollment-token` prints the global tenant's enrollment token (the
token and a newline, nothing else) and exits. It reads the database the config
names, so run it as the service account, for example
`sudo -u thewatcher TheWatcherServer --print-enrollment-token --config /etc/thewatcher/TheWatcherServer.conf`,
or in an elevated prompt on Windows. It creates nothing: with no config, no
database, or a database no server has started on yet, it exits `1` and says so
on stderr, so start the server once first. Other tenants' tokens are on the
dashboard's Agents page; see
[ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md).

### Creating the first config

`--init-config` is what the packages and the Windows installers run to create
the first config. It needs no database, opens no sockets and writes no log
file. It prints the path it created and, for a new server config, the path of
the file that holds the password for the first dashboard sign-in.

```bash
TheWatcherServer --init-config --config /etc/thewatcher/TheWatcherServer.conf --db-path /var/lib/thewatcher/thewatcher.db
TheWatcherAgent --init-config --config /etc/thewatcher-agent/TheWatcherAgent.conf --server-host monitor.example.internal --enrollment-token 'paste-the-tenant-token-here'
```

- **An existing config is never read or changed.** The command prints that the
  config exists and exits `0`, so it is safe to run on every upgrade. Delete the
  file first to have a new one made (that also makes a new key pair).
- **Server.** The new config has a generated CURVE key pair, `API_HOST=127.0.0.1`
  (the HTTP API is plain HTTP, so it stays off the network until a TLS reverse
  proxy is in front). It holds no enrollment token: each tenant has its own in
  the database, made when the tenant is, and the global tenant's when the
  server first sets up its database. Read it on the Agents page or with
  `--print-enrollment-token`. `--db-path` puts the SQLite database somewhere
  other than beside the config, which the packages use so the config directory
  holds only config and keys. It must be an absolute path on one line.
- **The first dashboard password (server).** When the database the new config
  names does not exist yet, a new password for the built-in admin `thewatcher`
  is written to `initial-admin-password.txt` beside the config, owner-only like
  the config, replacing any file left there by a database that is gone. The
  output names the file, never the password: the installers read it from there
  and show it at the end of the install. When the database exists (a file with
  something in it), its accounts keep their passwords and nothing is written. An
  empty file counts as no database: SQLite makes a new one in it
  ([Authentication And RBAC](#authentication-and-rbac)). The password is
  written before the config, so if it cannot be written there is no config
  either, and running the command again tries both.
- **Agent.** `--server-host` is required: a host name, an IPv4 address or a
  bracketed IPv6 address (`[2001:db8::10]`), without spaces. A port or a `tcp://`
  prefix is accepted and ignored, as for `THEWATCHER_SERVER`: the agent always
  uses ports 5555 and 5556. The new config has the agent's id and CURVE key pair
  as well. Without `--server-host` the command fails and writes nothing, because
  an agent that defaults to `127.0.0.1` looks configured and monitors nothing.
  `--enrollment-token` is the enrollment token of the tenant the agent joins
  (an admin sees it on the dashboard's Agents page). It is not optional now:
  an agent without it is refused when it enrolls.
- **Nothing is written on a bad value.** A line break in any value, a relative
  `--db-path`, a `--db-path` that names a directory or an unbracketed IPv6
  address is refused with exit status `1`.
- **Run it as the account the service runs as, or hand the directory over.** The
  server accepts a config directory owned by root or by the user it runs as.
  Run as root against a directory the service user already owns and it refuses,
  as it does at startup; the packages create the config as root in a root-owned
  directory and then hand the directory to the service user.

### Exit status

The server exits `0` after a clean stop (Ctrl+C, SIGTERM or a service stop)
and `1` after a startup failure (bad config, a port that cannot be bound, a
bad `--log-level`) or when the server worker fails while running. Restart
policies such as systemd `Restart=on-failure` and Windows service recovery
therefore act on real failures.

## Runtime Settings Flow

The dashboard writes per-agent runtime settings through the server API. The
server persists `collection_interval`, `heartbeat_interval`, `process_limit`, and `collector_config`
in the agents table. After every metrics submission, the agent sends a
`CONFIG_REQUEST`; the server responds with `CONFIG_UPDATE` containing the
current persisted settings. Agents apply the heartbeat cadence, process watches,
and collector settings from that config so watched executables are reported even
when they are outside the top process sample.

Agents establish all ZeroMQ connections. The server never dials agents.
