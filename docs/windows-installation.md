# Windows Installation Guide

A complete walk-through for installing and configuring the TheWatcher server
and agent on Windows 10/11 or Windows Server (x86_64). The server runs on one
host; the agent runs on every host you want to monitor.

Related guides: [Linux](linux-installation.md),
[Reverse proxy for the dashboard](reverse-proxy.md), every option in
[Configuration](configuration.md), and installer internals (upgrades from older
installers, ACL details) in [Installation](installation.md).

All commands run in an **elevated** PowerShell (Run as administrator).

> **The installers set the service up (0.10.3 and later).** The server installer
> creates the config (a CURVE key pair and the API on loopback), registers the
> service with restart-on-failure, opens ports 5555 and 5556 on the Domain and
> Private firewall profiles (first install only) and starts it. The agent
> installer asks for the server address and the enrollment token of the tenant
> the agent joins (or takes `/SERVER=<host>` and the `ENROLLMENT_TOKEN`
> environment variable for a silent install). Given an address it creates the
> config, registers the service and starts it; **without one** it registers the
> service with a manual start type and does not start it, and step 3 below finishes it.
> See [Installation](installation.md#windows-exe-installers). After an installer
> run, skip the first-run steps below (2.1 and the service registration) and use
> this guide to check the result, edit the config, approve agents and
> troubleshoot. Those steps are for a manual install from the binaries.

## What talks to what

| Port | Where | Who connects | Purpose |
| --- | --- | --- | --- |
| `5555/tcp` | server | agents (outbound from the agent) | Encrypted metrics, heartbeats, commands |
| `5556/tcp` | server | agents | Enrollment (plaintext, one request per attempt) |
| `8080/tcp` | server | the dashboard or your reverse proxy | REST API, plain HTTP |

The agent only makes outbound connections, so it needs no inbound firewall
rule. The server never dials an agent.

## 1. Run the installers

Download `thewatcher-server-windows-x86_64.exe` and
`thewatcher-agent-windows-x86_64.exe` from the
[rolling release](releases.md), and check them against `SHA256SUMS`:

```powershell
Get-FileHash .\thewatcher-server-windows-x86_64.exe -Algorithm SHA256
```

The two installers are independent. Run the **server** installer on the server
host and the **agent** installer on every monitored host (both on the server
host if you want it monitored). Each installs and registers only its own
service and uninstalls on its own.

For a silent install (deployment tools, scripts):

```powershell
.\thewatcher-agent-windows-x86_64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="$env:TEMP\thewatcher-agent-install.log"
```

Exit code `0` is success. Exit code `10` means the files were installed but a
service could not be registered or started; the log and the finished page give
the exact command to run. Details are in
[Installation](installation.md#windows-exe-installers).

A first install of the server shows the password for the first dashboard
sign-in on a page after installing. Copy it from there; a silent install shows
no pages, so read it from the file named in step 2.5.

| Item | Location |
| --- | --- |
| Server binary | `C:\Program Files\TheWatcher\server\TheWatcherServer.exe` |
| Agent binary | `C:\Program Files\TheWatcher\agent\TheWatcherAgent.exe` |
| Dashboard bundle (server installer) | `C:\Program Files\TheWatcher\dashboard` |
| Config and logs | `C:\ProgramData\TheWatcher` (SYSTEM and Administrators only) |
| Services | `TheWatcherServer`, `TheWatcherAgent` |

From 0.10.3 the server installer creates the config and starts the service, as
the note above says, so step 2.1 is only for a manual install from the binaries
(it starts the service once, briefly, to generate the config). An agent installed
without a server address is registered but not started until you give it one;
step 3 below does that.

Not using the installers (a zip of the binaries, or a build from source)? Copy
the binaries anywhere, then follow
[Service Installation](service-installation.md) to register the services with
`--install-service --config <path>`. Everything after this step is the same.

## 2. Configure and start the server

### 2.1 Generate the config with a first run

Let the server create its own config. The generated file contains a CURVE key
pair, and a config with no key pair makes the server run **without** encryption
on the agent data port. Do not write the file by hand.

```powershell
sc.exe start TheWatcherServer
Start-Sleep -Seconds 5
sc.exe stop TheWatcherServer
Get-Content C:\ProgramData\TheWatcher\TheWatcherServer.conf
```

### 2.2 Edit the config

Open the file in an elevated editor:

```powershell
notepad.exe C:\ProgramData\TheWatcher\TheWatcherServer.conf
```

Change the lines below and leave `SERVER_PUBLIC_KEY` and `SERVER_SECRET_KEY` as
generated:

```text
# The API is plain HTTP. With a reverse proxy on this host, listen on loopback
# only; without one, restrict port 8080 with the firewall instead.
API_HOST=127.0.0.1
API_PORT=8080

# Only with a reverse proxy: the proxy address(es) whose X-Real-IP /
# X-Forwarded-For headers are believed for login throttling.
TRUSTED_PROXIES=127.0.0.1,::1
```

`DB_PATH` defaults to `thewatcher.db` beside the config file
(`C:\ProgramData\TheWatcher\thewatcher.db`), which is already inside the
protected directory. For PostgreSQL see `DB_TYPE` and `POSTGRES_DSN` in
[Configuration](configuration.md); the Windows server build is SQLite-only
unless you build from source with the `postgres` cargo feature
([Build Environment](build-environment.md#postgresql-support-in-the-server)).

### 2.3 Open the firewall and start

Allow the agent ports from your monitored network only:

```powershell
New-NetFirewallRule -DisplayName 'TheWatcher server (agents)' -Direction Inbound -Protocol TCP -LocalPort 5555,5556 -RemoteAddress 10.0.0.0/8 -Action Allow
```

Do not open `8080` when a reverse proxy on the same host reaches it over
loopback.

```powershell
sc.exe start TheWatcherServer
Get-Content C:\ProgramData\TheWatcher\TheWatcherServer.log -Tail 20
```

The log should show the config path, the public key and `Running`.

### 2.4 Restart the service on failure

The server exits with a non-zero code on a startup or fatal runtime failure.
Tell Windows to restart it in that case:

```powershell
sc.exe failure TheWatcherServer reset= 86400 actions= restart/5000/restart/5000/restart/30000
sc.exe failureflag TheWatcherServer 1
```

### 2.5 Check the API and sign in

```powershell
curl.exe -i http://127.0.0.1:8080/api/agents
```

`401 Unauthorized` means the API is up and wants a session. Serve the dashboard
through a reverse proxy with HTTPS ([Reverse proxy](reverse-proxy.md)) and sign
in as `thewatcher`, with the password the server installer showed on the page
after installing. A silent install or a manual one (step 2.1) shows no page; the
password is also in a file beside the config that only SYSTEM and Administrators
can read. In an elevated PowerShell:

```powershell
Get-Content C:\ProgramData\TheWatcher\initial-admin-password.txt
```

The first sign-in asks you to choose a new password, and the server deletes that
file once you have changed it
([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)). Browsers will not keep the `Secure`
session cookie over plain HTTP, so sign-in only works through HTTPS (or
`localhost`).

## 3. Configure and start the agent

Repeat on every monitored host.

Create the agent config. The agent generates its `AGENT_ID` and CURVE key pair
on first start and learns the server's public key when you approve it, so only
the server address and the enrollment token belong in the file. Each tenant has
its own token, kept in the database and not in the server config; an admin sees
it on the dashboard's Agents page, and on the server host, once the server has
started, `& 'C:\Program Files\TheWatcher\server\TheWatcherServer.exe' --print-enrollment-token`
prints the global tenant's
([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)):

```powershell
@'
THEWATCHER_SERVER=monitor.example.internal
# The enrollment token of the tenant this agent joins:
ENROLLMENT_TOKEN=<the tenant's token>
'@ | Set-Content -Encoding ascii C:\ProgramData\TheWatcher\TheWatcherAgent.conf

sc.exe start TheWatcherAgent
sc.exe failure TheWatcherAgent reset= 86400 actions= restart/5000/restart/5000/restart/30000
sc.exe failureflag TheWatcherAgent 1
Get-Content C:\ProgramData\TheWatcher\TheWatcherAgent.log -Tail 20
```

`THEWATCHER_SERVER` is a host name or IP address; the agent derives
`tcp://<host>:5555` and `tcp://<host>:5556` from it. Other options (intervals,
log level, explicit endpoints) are in
[Configuration](configuration.md#agent-config).

If you need the agent to watch log files, give the **service** the allowed
directories (separated by `;`); to watch the Windows Event Log, give it the
allowed channels (separated by `,`, named as Event Viewer names them). Without
these, monitoring of files and of the Event Log is disabled. Each string in
the value is one variable:

```powershell
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\TheWatcherAgent -Name Environment -Type MultiString -Value @('LOG_ALLOWED_DIRS=C:\inetpub\logs;D:\app\logs', 'LOG_ALLOWED_EVENT_CHANNELS=System,Application')
Restart-Service TheWatcherAgent
```

The agent service runs as LocalSystem, which can read every channel, Security
included. Matched events appear on the dashboard, so allow only the channels
whose contents may be shown there. Admin and Operational channels can be
watched; Analytic and Debug channels cannot, even as LocalSystem, because
Windows offers no subscription to them (Event Viewer lists a channel's type
in its properties). See
[Configuration](configuration.md#journal-and-event-log-monitors).

### Approve the agent

The agent enrolls and then keeps retrying until an operator approves it.

1. Sign in to the dashboard.
2. Open **Pending Enrollments** and check that the host and address are the
   machine you expect. Enrollment is trust-on-first-use; the tenant's
   enrollment token only lets a host ask, and you decide here.
3. Approve it and assign a group.
4. Within a few seconds the agent writes `SERVER_PUBLIC_KEY` and
   `SERVER_PUBLIC_KEY_FINGERPRINT` into its config, reconnects over CURVE and
   appears under Monitoring and Agents.

## 4. Operate

| Task | Command |
| --- | --- |
| Status | `Get-Service TheWatcherServer, TheWatcherAgent` |
| Restart after a config change | `Restart-Service TheWatcherServer` |
| Log files | `C:\ProgramData\TheWatcher\TheWatcherServer.log`, `...\TheWatcherAgent.log` |
| Raise log detail | `LOG_LEVEL=debug` in the config, then restart |
| Service events | Event Viewer, Windows Logs, System (source `Service Control Manager`) |

**Upgrade.** Run the newer installer. It stops its own service, replaces the
files, registers the service again and starts it if it was running. Config,
keys and the database in `C:\ProgramData\TheWatcher` are kept. Upgrading the
server from a release before 0.13.0 needs a new database and the agents
approved again: follow
[Upgrading to 0.13.0](installation.md#upgrading-to-0130-from-an-earlier-release).

**Back up** the config and the database together. The server config holds the
CURVE secret key: restoring a database with a new key pair means every agent
must be re-enrolled. The backup contains that key, so keep its permissions as
restricted as the original.

- **SQLite (the default).** The database is in `C:\ProgramData\TheWatcher`.
  Copying it while the server writes can give a backup that will not restore,
  so stop the server, copy the folder with its permissions, start it:

  ```powershell
  Stop-Service TheWatcherServer
  robocopy C:\ProgramData\TheWatcher D:\Backups\TheWatcher /E /COPYALL
  Start-Service TheWatcherServer
  ```

- **PostgreSQL (`DB_TYPE=postgres`, source builds only).** The data lives in
  the PostgreSQL server, so the copy above does not include it. Back up the
  database named by `POSTGRES_DSN` as well (the server can keep running), and
  restore into an empty database with the server stopped:

  ```powershell
  pg_dump.exe --format=custom --file=thewatcher.dump "<POSTGRES_DSN>"
  pg_restore.exe --dbname="<POSTGRES_DSN>" --clean --if-exists thewatcher.dump
  ```

**Uninstall.** Settings, Apps, Installed apps, then the TheWatcher server or
agent entry. The service is removed; `C:\ProgramData\TheWatcher` is kept.
Delete it yourself if you want the keys and database gone.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Server refuses to start naming a directory and a reason | The config directory, or one above it, lets another account write. See [Fixing a rejected config directory](#fixing-a-rejected-config-directory). |
| `sc.exe start` reports error 1053 or the service stops at once | Read `TheWatcherServer.log` and the System event log. A bad config value stops startup with the key and line named. |
| Port already in use | `Get-NetTCPConnection -LocalPort 5555,5556,8080 -State Listen` shows the owner. Change `BIND_ADDRESS`, `ENROLLMENT_ADDRESS` or `API_PORT`. |
| Agent stays pending forever | Nobody approved it, or the server refuses its token. The server log says `Enrollment rejected: unknown enrollment token` or `no enrollment token`, and the agent keeps retrying. Copy the token from the dashboard's Agents page into the agent's `ENROLLMENT_TOKEN` (a regenerated token replaces the old one) and restart the service. |
| Agent cannot reach the server | `Test-NetConnection monitor.example.internal -Port 5555` (and `5556`) from the agent host; check the firewall on the server. |
| Agent log says the enrollment reply has no key | The server runs without CURVE because its config has no key pair. Step 2.1 does not repair this: it loads an existing config as it is and generates keys only when there is no file. Stop the service, rename the config (`Rename-Item C:\ProgramData\TheWatcher\TheWatcherServer.conf TheWatcherServer.conf.bak`), repeat 2.1 to generate a new one, reapply the settings from 2.2, and start the service. If you have a backup of the original config, restore its `SERVER_PUBLIC_KEY` and `SERVER_SECRET_KEY` into the new file instead of keeping new keys, and agents carry on. With new keys, an agent that already pinned the old key rejects the new one: delete `SERVER_PUBLIC_KEY` and `SERVER_PUBLIC_KEY_FINGERPRINT` from its `TheWatcherAgent.conf` and restart the service, and it enrolls again and learns the new key (approve it again if it shows as pending). Do not use `--insecure` as a fix. |
| Dashboard signs you out at once or every save fails with 403 | Not using HTTPS, or the proxy is not forwarding `Host` and `X-Forwarded-Proto`. See [Reverse proxy](reverse-proxy.md#troubleshooting). |

## Fixing a rejected config directory

When the server refuses to start because of permissions, the error names the
folder and the account that can write to it. Fix only that, in this order.

1. **Inspect the folder the error names.** The entries for the named account
   show its rights and inheritance flags, for example `(OI)(CI)(M)`. An account
   can have several entries with different flags; read all of them:

   ```powershell
   icacls 'C:\ProgramData\TheWatcher'
   ```

   What counts as unsafe depends on the folder:

   | Folder | Unsafe for any account except SYSTEM, Administrators and the account running the service |
   | --- | --- |
   | The config folder itself | Anything that writes or changes it: `W`, `WD`, `AD`, `WEA`, `WA`, `D`, `DC`, `WDAC`, `WO`, `M`, `F` |
   | A folder above it | Only what lets someone replace the config folder: `D`, `DC`, `WDAC`, `WO`, `M` (it contains `D`), `F`. The right to add files or folders (`WD`, `AD`) is accepted there, and so are entries that apply only to children (`IO`) |

   Read and execute (`R`, `RX`) are always fine. An entry on a folder above that
   the config folder inherits (flags `OI` or `CI`) counts for the config folder
   too, so judge it by the first row.

2. **The config folder itself** (`C:\ProgramData\TheWatcher` or the folder your
   `--config` path points into). You own this folder, so reset it to the
   installer's permissions. This stops inheriting from the parent, removes
   the Users, Authenticated Users and Everyone grants, and grants
   Administrators and SYSTEM full control:

   ```powershell
   icacls 'C:\ProgramData\TheWatcher' /inheritance:r /remove:g '*S-1-5-32-545' '*S-1-5-11' '*S-1-1-0' /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'
   ```

   If the step 1 listing still shows another account with an unsafe right, it
   has a direct grant; remove it with `icacls <folder> /remove:g <account>`.

3. **Any other folder the error names** (for example a folder above a custom
   config path). Do not reset it: other software may rely on its permissions,
   and only the rights in the second row of the table are a problem. `/grant:r`
   and `/remove:g` both act on **all** of an account's explicit entries, so
   keep what you want to preserve:

   1. From the step 1 listing, write down every entry for the named account,
      with its flags.
   2. Remove them all: `icacls 'D:\Services' /remove:g 'CONTOSO\appteam'`.
   3. Add back each entry you wrote down, with the same flags and without the
      unsafe rights. Here an entry `(OI)(CI)(M)`, a problem only because
      Modify contains `D`, becomes read and execute with the same flags, plus
      write for that folder only. Write carries no `OI` or `CI`, because the config
      folder would inherit it and the first row forbids it there:

      ```powershell
      icacls 'D:\Services' /grant 'CONTOSO\appteam:(OI)(CI)RX' /grant 'CONTOSO\appteam:W'
      ```

   An entry marked `(I)` is inherited and cannot be edited here; make the
   change on the parent folder it comes from, or move the config to a folder
   you control and pass `--config`. Leave every other account's entries alone.

4. **Check** by running step 1 again, then start the service. Read-only
   entries for other accounts are accepted.
