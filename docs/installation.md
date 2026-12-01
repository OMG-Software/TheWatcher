# Installation

This document covers installing TheWatcher after the build environment is
ready. Build tool setup is covered in [Build Environment](build-environment.md).

Step-by-step guides for installing and configuring the server and the agent from
the prebuilt packages:

- [Linux Installation Guide](linux-installation.md): packages, service users,
  configuration, systemd units, firewall.
- [Windows Installation Guide](windows-installation.md): installers,
  configuration, services, firewall.
- [Reverse Proxy](reverse-proxy.md): publishing the dashboard over HTTPS with
  nginx, Apache httpd, Caddy or IIS.

This page is the reference for build outputs, the Windows installer internals
and upgrades from older installers.

## Prerequisites

### Server

- Windows 10/11 x64, Linux, or BSD.
- A writable config/log directory.
- Network listeners available for:
  - `5555/tcp` agent data and commands;
  - `5556/tcp` enrollment;
  - `8080/tcp` REST API.
- SQLite support from the built binary. No external SQLite service is required.
- Optional: a PostgreSQL server (14 or later) if you set `DB_TYPE=postgres`.
  The server binary must have been built with PostgreSQL support; see
  [Build Environment](build-environment.md). See [Configuration](configuration.md)
  for the settings and [High-Availability Topology](ha-topology.md) for a
  two-node setup.
- The generated server CURVE public key is returned to agents in approved
  enrollment responses and then pinned by the agent.

### Agent

- Windows 10/11 x64, Linux, or BSD.
- Outbound network access to the server on `5555/tcp` and `5556/tcp`.
- A writable config/log directory.
- `THEWATCHER_SERVER=<server-host-or-ip>` in `TheWatcherAgent.conf`.
- Optional `SERVER_PUBLIC_KEY=<server-public-key>` and
  `SERVER_PUBLIC_KEY_FINGERPRINT=<fingerprint>` only when pre-pinning a known
  server identity before first enrollment.
- User-space permission to read the local OS counters used by the collectors.

### Dashboard

- Node.js and npm for building or running the Vite dev server.
- Server REST API reachable from the browser or from the web server proxy.
- For development: Vite dev server on `127.0.0.1:5173`.
- For public use: a reverse proxy (nginx, Apache httpd, Caddy or IIS) serving
  the dashboard bundle over HTTPS and proxying `/api` to the TheWatcher server
  API; see [Reverse Proxy](reverse-proxy.md).

The Vite dev server is intended for development. For public access, build the
dashboard and serve the static files with a web server.

### Build Machine

- Meson 1.4+, Ninja, and the C++ toolchain described in
  [Build Environment](build-environment.md).
- CMake on PATH (Meson drives the libzmq subproject build via CMake).
- Visual Studio 2022 Build Tools on Windows.
- npm for dashboard build and tests.

## Build Artifacts

Build the server and agent from the repository root:

```powershell
.\meson-build.cmd
```

Equivalent direct invocation:

```bash
meson setup builddir-release --buildtype=release --default-library=static
meson compile -C builddir-release
```

The Windows binaries are written under:

```text
builddir-release\server\TheWatcherServer.exe
builddir-release\agent\TheWatcherAgent.exe
```

The dashboard production bundle is written to `dashboard\dist`:

```powershell
cd dashboard
npm.cmd install
npm.cmd run build
```

The C++ server currently exposes the REST API. It does not serve the dashboard
production bundle itself, so run the Vite dev server during development or host
`dashboard\dist` behind a reverse proxy ([Reverse Proxy](reverse-proxy.md)).

Default dashboard login after first database initialization:

```text
username: thewatcher
password: look_at_me
```

Change this account immediately after initial setup once user-editing controls
are available for your deployment process.

## Prebuilt Packages

Every push to `main` publishes server and agent packages for Windows, FreeBSD
and the major Linux distros to the rolling `latest` release on GitHub. Use them
instead of building from source. [Rolling Release](releases.md) lists the
assets, the install command for each package manager, and what the packages do
not include yet (service units, signatures).

## Dashboard Publishing

The server does not serve the dashboard. Publish it with a reverse proxy that
terminates HTTPS, serves the static bundle and forwards `/api/` to the server.
Plain HTTP does not work for sign-in, because the session cookie is `Secure`.
The complete nginx, Apache httpd, Caddy and IIS configurations, with the
headers the API requires, are in [Reverse Proxy](reverse-proxy.md).

The server packages and the Windows server installer already carry the built
bundle ([Rolling Release](releases.md#what-is-in-the-packages)). To build it
yourself on the host that will publish it:

```bash
cd dashboard
npm install
npm run build
```

The bundle is then in `dashboard/dist`.

### Development-Only nginx Proxy To Vite

Use this only when actively developing the dashboard, on a trusted network.
It is plain HTTP, so browsers will not keep the `Secure` session cookie on
a real host name; for anything else use [Reverse Proxy](reverse-proxy.md). Keep
Vite bound to loopback and let nginx expose it.

```bash
cd dashboard
npm run dev -- --host 127.0.0.1
```

```nginx
server {
    listen 80;
    server_name watcher-dev.example.com;

    location /api/ {
        proxy_pass http://127.0.0.1:8080/api/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        proxy_pass http://127.0.0.1:5173/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
```

### Development-Only Apache httpd Proxy To Vite

Use this only when actively developing the dashboard.

```apache
<VirtualHost *:80>
    ServerName watcher-dev.example.com

    ProxyPreserveHost On
    ProxyPass        "/api/" "http://127.0.0.1:8080/api/"
    ProxyPassReverse "/api/" "http://127.0.0.1:8080/api/"

    ProxyPass        "/" "http://127.0.0.1:5173/"
    ProxyPassReverse "/" "http://127.0.0.1:5173/"
</VirtualHost>
```

## Recommended Windows Layout

Use `C:\ProgramData\TheWatcher` for service configs and logs:

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\TheWatcher
```

Recommended files:

```text
C:\ProgramData\TheWatcher\TheWatcherServer.conf
C:\ProgramData\TheWatcher\TheWatcherServer.log
C:\ProgramData\TheWatcher\TheWatcherAgent.conf
C:\ProgramData\TheWatcher\TheWatcherAgent.log
```

The server creates `TheWatcherServer.conf` on first run if it does not exist.
The agent creates `TheWatcherAgent.conf` on first run if it does not exist.

The config directory holds the server and agent CURVE secret keys. On POSIX
installs the generated config files are owner-only (`0600`). On Windows,
restrict the directory to SYSTEM and Administrators (the 0.8.0 installer
does this automatically; for manual layouts run the equivalent of):

```powershell
icacls C:\ProgramData\TheWatcher /inheritance:r /remove:g "*S-1-5-32-545" "*S-1-5-11" "*S-1-1-0" /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"
icacls "C:\ProgramData\TheWatcher\*" /reset /T /C
icacls C:\ProgramData\TheWatcher /T
```

The first command removes the `Users` grant that installers before 0.8.0
added. `/grant:r` alone does not remove it. The second command makes existing
files inherit only the restricted ACL; skip it when the directory is empty. Use
the third command to confirm that only `Administrators` and `SYSTEM` remain.

### Upgrading from an installer that used `server.json`

Older Windows installers registered the server service with
`--config C:\ProgramData\TheWatcher\server.json`. The server wrote a
`KEY=VALUE` file at that path, the same format as `TheWatcherServer.conf`. The
current installer copies it to the new name and keeps the original as a
backup, as described below.

Steps 0 to 2 run in `PrepareToInstall`, before any file is touched. Inno Setup
carries on after an error raised later in the install, but a failure here
aborts the install cleanly with a message, so the server can never be
registered against a missing or keyless `TheWatcherServer.conf` (the server
would generate a new CURVE keypair, or run without CURVE, and every enrolled
agent would break).

The services that were running before the upgrade are started again whatever
happens next, server first:

- a later step in `PrepareToInstall` fails: no file has been replaced yet, so
  they start on their old registrations, and the abort message says whether
  that worked;
- the file copy fails or you cancel it: they start on their old registrations
  when Setup exits, and the setup log (`/LOG`) says whether that worked;
- the install finishes: they start on their new registrations after step 3.
  A service that does not start is reported as in step 3 (exit code 10).

A service that was stopped before the upgrade, or a fresh install, is not
started; see [Windows Services](#windows-services).

The steps are:

0. checks, before stopping anything, that a `server.json` without a
   `TheWatcherServer.conf` next to it can be migrated (see below). If it
   cannot, the installer refuses to continue and the running install is left
   exactly as it was;
1. stops the TheWatcher agent and server services, waiting up to 30 seconds
   for each. A service that is not installed or already stopped is skipped; if
   an installed service cannot be stopped the installer aborts, so stop it
   manually and run the installer again. It then creates the config directory
   and restricts it to SYSTEM and Administrators;
2. copies `server.json` to `TheWatcherServer.conf` when the old file exists,
   `TheWatcherServer.conf` does not (an existing `.conf` is never overwritten,
   and `server.json` is kept as a backup), and `server.json` has non-comment
   `SERVER_PUBLIC_KEY=<key>` and `SERVER_SECRET_KEY=<key>` lines whose values
   are 40-character Z85 keys (spaces around `=` are fine and a repeated key
   keeps its last value, as in the server parser). The file is copied
   unchanged, so the server keeps the CURVE identity it had and agents keep
   working. The installer checks the form of each key but cannot check that
   the two keys are a pair; the server checks that when it starts with the
   new config, and a pair that does not match makes the start fail, which is
   reported as below. The copy is read back and must
   pass the same check; a failed or incomplete copy is deleted, so the next run
   migrates again instead of finding a broken `.conf`. An unreadable
   `server.json` aborts the install;
3. after the files are copied, removes the old service registration (skipped
   when the service is not installed), waits up to 30 seconds for it to
   disappear, and registers it again so the service command line points at
   `TheWatcherServer.conf`, retrying 5 times if the old service is still marked
   for deletion. Exit codes are checked in the installer script, because
   `[Run]` entries cannot check them. Registration cannot abort an install that
   has already copied its files, so a failure here is reported instead: the
   installer shows an error with the exact
   `--install-service --config <path>` commands to run as Administrator, the
   finished page repeats them, and the setup process exits with code 10 (so
   silent installs can detect it; `/LOG` records the message). Close
   `services.msc` and run the installer again if the old service is still marked
   for deletion. The services that were running before the upgrade are then
   started; one that does not start is reported the same way (message,
   finished page, exit code 10), so check its log and the Windows event log
   and start it with `sc.exe start <name>`.

If `server.json` lacks either key line or a key is not a valid Z85 key (for
example JSON you wrote by hand, even if it mentions both keys, or a file with
an empty `SERVER_PUBLIC_KEY`) and there is no `TheWatcherServer.conf`, the
installer stops at step 0 without changing anything; the message names the
key that is missing or malformed, never its value. Copy the settings into
`TheWatcherServer.conf` yourself, keeping the old `SERVER_PUBLIC_KEY` and
`SERVER_SECRET_KEY` (without them the server generates a new keypair, or runs
without CURVE, and every agent must be re-enrolled), then run the installer
again. `server.json` is never modified.

## Foreground Install

Foreground mode is the simplest local setup. No service registration is needed.

Create the server config and print its public key:

```powershell
.\builddir-release\server\TheWatcherServer.exe --config C:\ProgramData\TheWatcher\TheWatcherServer.conf
```

Stop it with `Ctrl+C` if you only wanted to create the config. Normal agents
learn the public key from the approved enrollment response, so copying the key
into each agent config is not required.

Create or edit `C:\ProgramData\TheWatcher\TheWatcherAgent.conf`:

```text
THEWATCHER_SERVER=127.0.0.1
```

Start the agent:

```powershell
.\builddir-release\agent\TheWatcherAgent.exe --config C:\ProgramData\TheWatcher\TheWatcherAgent.conf
```

Open the dashboard and approve the pending agent.

## Windows Services

Install the server service:

```powershell
.\builddir-release\server\TheWatcherServer.exe --install-service --config C:\ProgramData\TheWatcher\TheWatcherServer.conf
```

Install the agent service:

```powershell
.\builddir-release\agent\TheWatcherAgent.exe --install-service --config C:\ProgramData\TheWatcher\TheWatcherAgent.conf
```

Start and stop services:

```powershell
sc.exe start TheWatcherServer
sc.exe stop TheWatcherServer
sc.exe start TheWatcherAgent
sc.exe stop TheWatcherAgent
```

Uninstall services:

```powershell
.\builddir-release\server\TheWatcherServer.exe --uninstall-service
.\builddir-release\agent\TheWatcherAgent.exe --uninstall-service
```

Use `--service-name <name>` on install, service mode, and uninstall when
running multiple instances on one machine.

## Windows EXE Installers

The server and the agent have separate installers, built from one Inno Setup
script. For installing and configuring them step by step, see the
[Windows Installation Guide](windows-installation.md); this section covers how
they are built and what they do. The script is:

```text
packaging\windows\TheWatcher.iss
```

The script builds the component named by the `THEWATCHER_COMPONENT` environment
variable (`server` or `agent`) and refuses to compile without it. Each
installer has its own identity, so they install, upgrade and uninstall
independently, and each only stops, registers and starts its own service. The
rolling release ([Rolling Release](releases.md)) publishes both.

Prerequisites:

- Build the server and agent with `.\meson-build.cmd` (or `meson compile -C
  builddir-release TheWatcherServer TheWatcherAgent`).
- Build the dashboard with `npm.cmd run build` if the server installer should
  include static dashboard files.
- Install Inno Setup 6 on the packaging machine.

Build both installers from the repository root (the path below is relative to
it; if you built the dashboard, `cd ..` out of `dashboard` first):

```powershell
foreach ($component in 'server', 'agent') {
  $env:THEWATCHER_COMPONENT = $component
  iscc.exe packaging\windows\TheWatcher.iss
}
```

Each is written to `packaging\windows\dist\TheWatcher-<component>-<version>-windows.exe`.

**Upgrading from the old combined installer.** Earlier versions had one
installer for both. Neither new installer reuses its identity, and both refuse
to run while that installation is present, so uninstall it first (Settings,
Apps, Installed apps). That removes both services and keeps the configuration
in `C:\ProgramData\TheWatcher`. Then install the server and agent installers you
need. A fresh install starts nothing, so afterwards start each service you
installed, once its configuration is in place:

```powershell
sc.exe start TheWatcherServer
sc.exe start TheWatcherAgent
```

The installers write application files under:

```text
C:\Program Files\TheWatcher
```

Both create `C:\ProgramData\TheWatcher`; the server installer installs
`TheWatcherServer` as a Windows service and the agent installer installs
`TheWatcherAgent`, each using its existing service install flags and removing
its own service on uninstall. Since 0.8.0 the installers
reset the config directory ACL to SYSTEM and Administrators only — earlier
installers granted `Users:modify`, so upgrades should re-run the 0.8.0
installer to pick up the restricted ACL. Edit
`C:\ProgramData\TheWatcher\TheWatcherAgent.conf` after installation so
`THEWATCHER_SERVER` points at the correct server before starting the agent
service. The agent writes `SERVER_PUBLIC_KEY` and
`SERVER_PUBLIC_KEY_FINGERPRINT` after the first approved enrollment.

## Linux And BSD

Linux and BSD builds use the same Meson targets. Run the binaries in
foreground mode under a host supervisor such as systemd, rc.d, or another
service manager. The Windows service flags intentionally return an
explanatory error outside Windows.

The [rolling-release packages](releases.md) install the binaries and the
dashboard bundle but no service unit. For Linux, the
[Linux Installation Guide](linux-installation.md) has the service users, config
and systemd units for the server and the agent. On the BSDs the supervisor
definition (rc.d) is yours to write.

Typical config paths:

```text
/etc/thewatcher/TheWatcherServer.conf
~/.config/thewatcher/TheWatcherAgent.conf
```

For daemon deployments, prefer explicit config paths owned by the service user
and pass `--config <path>` in the service definition.

## Network Ports

Defaults:

- `5555/tcp`: ZeroMQ agent data, heartbeats, command ACKs, and config refresh.
- `5556/tcp`: ZeroMQ enrollment.
- `8080/tcp`: HTTP REST API.
- `5173/tcp`: Vite dashboard dev server.

Agents connect outbound to the server. The server does not initiate network
connections to agents.
