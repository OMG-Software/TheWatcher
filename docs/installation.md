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

## Upgrading to 0.13.0 from an earlier release

Release 0.13.0 makes the server multi-tenant and starts from an empty
database: it does not read a database an earlier release made, and stops at
start with a message that says so, leaving that database untouched
([ADR-0023](adr/0023-the-multi-tenant-release-starts-from-an-empty-database.md)).
Upgrading therefore means a new database, a new password for `thewatcher`, and
approving every agent again. Metrics, alerts, history, users, silences,
maintenance windows, runbooks and views stay in the old database, which 0.13.0
never reads; set up again what you still need.

1. Install the 0.13.0 server package or installer as for any upgrade. Keep the
   server config: it holds the server's CURVE key, which the agents have
   pinned.
2. Stop the server service and move the old database aside, keeping it for a
   rollback:
   - **SQLite** (`DB_PATH`, `thewatcher.db` beside the config by default):
     rename the file, together with its `-wal` and `-shm` files when they are
     there, or point `DB_PATH` at a new file.
   - **PostgreSQL**: create an empty schema (`CREATE SCHEMA thewatcher13;`,
     owned by the server's role) and select it in `POSTGRES_DSN` with
     `options=-csearch_path=thewatcher13`, or point the DSN at a new database.
3. Delete `initial-admin-password.txt` beside the config if it is still there
   (it is when the first password was never changed): a file that is there is
   used as the new database's first password.
4. Start the server. It creates the global tenant and `thewatcher`, and writes a
   new first password to `initial-admin-password.txt`. Sign in as
   `thewatcher` with it and choose a new password
   ([Authentication](configuration.md#authentication-and-rbac)).
5. Set `ENROLLMENT_TOKEN` in every agent's config to the global tenant's
   token, shown to an admin on the dashboard's Agents page (or printed by
   `TheWatcherServer --print-enrollment-token`). The old token is refused:
   tokens now live in the database
   ([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)).
   Then restart the agent's service. An agent asks to enroll each time it
   starts, with the key it already has, so it appears under **Pending
   enrollments**; approve it there. Apart from the token, its config needs no
   change while the server keeps its key. If the server config, and with it
   the server key, was replaced, first
   remove `SERVER_PUBLIC_KEY` and `SERVER_PUBLIC_KEY_FINGERPRINT` from the
   agent config: the agent refuses a server key other than the one it pinned.
6. Create the users again, with their email addresses as logins.

To roll back, install the earlier release again and point it at the database
you moved aside in step 2.

## Prerequisites

### Server

- Windows 10/11 x64 or Linux. The server is written in Rust and runs on these
  two only; FreeBSD and the other BSDs have the C++ agent but no server
  ([ADR-0010](adr/0010-the-server-is-written-in-rust-for-linux-and-windows.md)).
- A writable config/log directory.
- Network listeners available for:
  - `5555/tcp` agent data and commands;
  - `5556/tcp` enrollment;
  - `8080/tcp` REST API.
- SQLite support from the built binary. No external SQLite service is required.
- Optional: a PostgreSQL server (14 or later) if you set `DB_TYPE=postgres`.
  The server binary must have been built with PostgreSQL support (the Linux
  packages are; the Windows server is not); see
  [Build Environment](build-environment.md#postgresql-support-in-the-server). See [Configuration](configuration.md)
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

- For the server and the Rust agent: Rust (rustup) and a C and C++ compiler
  with `make` (Visual Studio 2022 Build Tools on Windows); libpq's development
  files for PostgreSQL support on Linux. See
  [Build Environment](build-environment.md#rust-server-and-agent).
- For the C++ agent: Meson 1.4+, Ninja, CMake on PATH (Meson drives the libzmq
  subproject build via CMake) and the C++ toolchain described in
  [Build Environment](build-environment.md).
- npm for dashboard build and tests.

## Build Artifacts

Build the server and the Rust agent from the repository root
([Rust server](rust-server.md)):

```powershell
cargo build --release --locked
```

They are written to `target\release\TheWatcherServer.exe` and
`target\release\TheWatcherAgent.exe` (without `.exe` under
`target/release/` on Linux). On Linux, add
`--features thewatcher-server/postgres` for PostgreSQL support (needs libpq's
development files). The Windows server has no PostgreSQL support.

The C++ agent, the agent that FreeBSD and other Unix systems use, is built with
Meson from the repository root:

```powershell
.\meson-build.cmd
```

Equivalent direct invocation:

```bash
meson setup builddir-release --buildtype=release --default-library=static
meson compile -C builddir-release
```

It is written to `builddir-release\agent\TheWatcherAgent.exe`. Either agent
binary runs with the same config and options ([Rust agent](rust-agent.md)).

The dashboard production bundle is written to `dashboard\dist`:

```powershell
cd dashboard
npm.cmd install
npm.cmd run build
```

The server exposes the REST API. It does not serve the dashboard
production bundle itself, so run the Vite dev server during development or host
`dashboard\dist` behind a reverse proxy ([Reverse Proxy](reverse-proxy.md)).

The first dashboard sign-in is as the built-in account `thewatcher`, with a
password generated when its database is created
([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)).
The Windows server installer and the Linux server packages show it at the end
of a first install, where it is not lost in the other messages. Until that
sign-in replaces it, it is also kept in `initial-admin-password.txt` beside the
server config, which only administrators and the service can read; a server you
start yourself writes it there and logs where. The first sign-in asks for a new
password, and the server deletes the file once it has been changed.

## Prebuilt Packages

Every push to `main` publishes server and agent packages for Windows and the
major Linux distros, and an agent package for FreeBSD, to the rolling `latest`
release on GitHub. Use them
instead of building from source. Installing one sets the service up: the
service user, the config, the service definition and (when it can) the running
service, with no manual steps. [Rolling Release](releases.md) lists the assets,
the install command for each package manager and what each package does;
[Windows EXE Installers](#windows-exe-installers) and
[Linux And BSD](#linux-and-bsd) below cover the details and the options.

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
   for deletion. That run is still an upgrade: before it removes the old
   registration the installer leaves `<service>.replacing` in
   `C:\ProgramData\TheWatcher` (deleted once the new one is in place), so a firewall
   rule you narrowed stays and a service you had stopped stays stopped, although
   the service is gone by then. The services that were running before the upgrade are then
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
.\target\release\TheWatcherServer.exe --config C:\ProgramData\TheWatcher\TheWatcherServer.conf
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
.\target\release\TheWatcherServer.exe --install-service --config C:\ProgramData\TheWatcher\TheWatcherServer.conf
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
.\target\release\TheWatcherServer.exe --uninstall-service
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

- Build the server and agent from the repository root and stage them where
  the script reads them, `release-stage\server` and `release-stage\agent`, as
  the release workflow does:

  ```powershell
  cargo build --release --locked
  foreach ($component in 'server', 'agent') {
    New-Item -ItemType Directory -Force "release-stage\$component" | Out-Null
  }
  Copy-Item target\release\TheWatcherServer.exe release-stage\server\
  Copy-Item target\release\TheWatcherAgent.exe release-stage\agent\
  ```

  The release workflow also stages the Visual C++ runtime DLLs in
  `release-stage\crt`, which the installers put beside the executables; a
  local build without that folder relies on the runtime already installed on
  the target machine.
- Build the dashboard with `npm.cmd run build` if the server installer should
  include static dashboard files.
- Install Inno Setup 7 on the packaging machine. The release workflow uses
  `scripts\release\install-inno-setup.ps1`, which downloads the pinned version
  from the vendor's GitHub release, checks its SHA-256 and signature, and
  installs it; run it yourself to get the same compiler (add `-CurrentUser` to
  install without administrator rights):

  ```powershell
  $iscc = .\scripts\release\install-inno-setup.ps1 -Destination "$env:LOCALAPPDATA\InnoSetup7" -CurrentUser
  ```

  Use the path it prints in place of `iscc.exe` below. The script also compiles
  unchanged with version 6.7, but 7 is what ships.

Build both installers from the repository root (the path below is relative to
it; if you built the dashboard, `cd ..` out of `dashboard` first):

```powershell
foreach ($component in 'server', 'agent') {
  $env:THEWATCHER_COMPONENT = $component
  iscc.exe packaging\windows\TheWatcher.iss
}
```

Each is written to `packaging\windows\dist\TheWatcher-<component>-<version>-windows.exe`.

### What installing does

Run an installer as Administrator. It sets its service up completely:

| | Server installer | Agent installer |
| --- | --- | --- |
| Files | `C:\Program Files\TheWatcher\server` and `\dashboard` | `C:\Program Files\TheWatcher\agent` |
| Config | `C:\ProgramData\TheWatcher\TheWatcherServer.conf`, created with a CURVE key pair and `API_HOST=127.0.0.1` | `C:\ProgramData\TheWatcher\TheWatcherAgent.conf`, created from the server address and the enrollment token you give it |
| Service | `TheWatcherServer`, starts at boot, restarts after a failure | `TheWatcherAgent`, starts at boot, restarts after a failure |
| Firewall | Inbound TCP 5555 and 5556 for the server program, on the Domain and Private profiles only | None (the agent only connects out) |
| Started | Yes | Yes, once it has a server address |

`C:\ProgramData\TheWatcher` is limited to SYSTEM and Administrators, because
it holds the CURVE secret keys. The server config keeps the HTTP API on
loopback: publish the dashboard through a TLS reverse proxy,
or change `API_HOST` if you must.

**The enrollment token.** The server config holds no token. Each tenant has its
own enrollment token in the database, and a new agent joins the tenant whose
token it sends. An admin sees it on the dashboard's Agents page. To get the
global tenant's before you can sign in to the dashboard, start the server once,
then run
`& 'C:\Program Files\TheWatcher\server\TheWatcherServer.exe' --print-enrollment-token`
in an elevated prompt. Give it to every agent of that tenant
([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)).

**The server shows the dashboard password.** A first install of the server
shows a page after installing with the password for the first sign-in to the
dashboard as `thewatcher`, selected so that Ctrl+C copies it. Until that
sign-in replaces it, it is also in
`C:\ProgramData\TheWatcher\initial-admin-password.txt`, which only SYSTEM,
Administrators and the file's owner (the account that installed the server)
can read; the server deletes the file once the password has been
changed. A silent install shows no pages, so read it from the file. An upgrade,
or an install over a database that already exists, makes no new password and
shows no page. The setup log names the file but never holds the password
([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)).

**The agent asks where the server is.** The agent installer shows a page for the
server host name or IP address and the enrollment token. For a silent install
pass the address as `/SERVER=` and the token in the `ENROLLMENT_TOKEN`
environment variable:

```powershell
$env:ENROLLMENT_TOKEN = 'paste-the-tenant-token-here'
.\thewatcher-agent-windows-x86_64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SERVER=monitor.example.internal
```

The token is always needed: it is the enrollment token of the tenant the agent
joins. It is an
environment variable and not a switch because Setup's `/LOG=` writes its whole
command line to the log: a `/TOKEN=` switch would put the token in a file, while
the environment is not logged. The server address may not contain spaces or
quotation marks. The token may hold spaces and quotation marks (any single line
the server accepts) and reaches the agent exactly as typed. With no server
address the agent service is installed with a manual start type and left
stopped, because an agent started with no config would create one that points at
`127.0.0.1`. Run the installer again with `/SERVER=` (and the environment
variable) to finish: it creates the config, switches the service to automatic and
starts it.

**Upgrades.** Run a newer installer over the old one. It stops its own service,
replaces the files, registers the service again and starts it again only if it
was running. An existing config is never changed (`/SERVER=` and the token are
ignored, and the agent page is not shown), and an existing firewall rule is
left as you set it: it is added on a first install only. A service you stopped
yourself stays stopped.

**Failures.** Setup exits with code `10` when the files were installed but the
service could not be set up or started (the config could not be created, the
service could not be registered, a firewall rule or recovery setting failed, or
the service did not start). The finished page and the setup log name the
problem; silent installs show nothing, so check the exit code.

**Uninstall.** Settings, Apps, Installed apps. The service and the firewall rule
are removed. `C:\ProgramData\TheWatcher` stays, so reinstalling keeps the same
keys and agents do not have to enroll again. So does
`initial-admin-password.txt` if nobody has signed in yet, since its password
still opens the database kept there. Delete the folder to start from nothing.

**Upgrading from the old combined installer.** Earlier versions had one
installer for both. Neither new installer reuses its identity, and both refuse
to run while that installation is present, so uninstall it first (Settings,
Apps, Installed apps). That removes both services and keeps the configuration
in `C:\ProgramData\TheWatcher`. Then run the installers you need; they find the
existing config, so the services start as soon as they are installed.

Since 0.8.0 the installers reset the config directory ACL to SYSTEM and
Administrators only. Earlier installers granted `Users:modify`, so upgrades
should re-run an installer of 0.8.0 or later to pick up the restricted ACL.
The agent writes `SERVER_PUBLIC_KEY` and `SERVER_PUBLIC_KEY_FINGERPRINT` into its
config after the first approved enrollment.

## Linux And BSD

The Linux server and agent are the Cargo builds; on FreeBSD and the other BSDs
only the C++ agent exists (Meson). The binaries run in foreground
mode under a host supervisor. The Windows service flags intentionally return an
explanatory error outside Windows.

### Installing a package

The [rolling-release packages](releases.md) set the service up when you install
them. Install the server package on the server host and the agent package on
every monitored host; the packages are separate and independent.

| | Server package | Agent package |
| --- | --- | --- |
| Service user | `thewatcher` | `thewatcher-agent` |
| Config | `TheWatcherServer.conf`, created with a CURVE key pair and `API_HOST=127.0.0.1`; `DB_PATH` in the data directory | `TheWatcherAgent.conf`, created from the server address and the enrollment token you give it, or (Linux) with a placeholder for each |
| Config directory (mode 0700) | `/etc/thewatcher` (Linux only) | Linux `/etc/thewatcher-agent`, FreeBSD `/usr/local/etc/thewatcher-agent` |
| Log directory (mode 0750) | `/var/log/thewatcher` (Linux only) | Linux `/var/log/thewatcher-agent`, FreeBSD beside the config |
| Database | `/var/lib/thewatcher` (Linux only) | none |
| Service | systemd unit `thewatcher-server` (deb, rpm, Arch), OpenRC `thewatcher-server` (Alpine); there is no FreeBSD server package | the same, named `thewatcher-agent` (rc.d `thewatcher_agent`) |
| Firewall (Linux) | Opens TCP 5555 and 5556 when `ufw` or `firewalld` is running | none |

On Linux the service is enabled for boot and started now, unless the host has no
running init system (a container, a chroot, an image build). Then it is enabled and
starts at the next boot. On Debian and Ubuntu the start goes through
`deb-systemd-invoke` inside the package scripts, so a `policy-rc.d` that denies
starting services (a container, an image build) is honoured. **FreeBSD is
different** (it has the agent package only): `pkg` ends every process a package
script leaves running, so the package enables the service in `rc.conf` but
cannot leave it running; start it once the install has finished with
`service thewatcher_agent start` (`service thewatcher_agent onestart` if
`rc.conf` has it set to `NO` or empty, which rc.subr otherwise refuses).

**The server shows the dashboard password.** On a first install the server
package's setup ends with a banner, printed after all of its other messages,
that holds the password for the first sign-in to the dashboard as `thewatcher`
(in bold on a terminal). The package manager may still print lines of its own
after it, such as trigger processing; the banner's rules of `=` make it easy to
find above them. It is printed even when a later step of the install
failed, because the password exists either way. Until that sign-in replaces it,
it is also in `/etc/thewatcher/initial-admin-password.txt`, mode 0600 and owned
by the service user, so only root and the service can read it; the server
deletes it once the password has been changed. An upgrade, an install over an
existing config, or a config whose database already exists makes no new
password and prints no banner
([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)).

**Tell the agent where the server is.** An installer cannot know the server's
address. On Linux the agent package installs a config with a placeholder for the two
values the agent needs for its first start, enables the service and leaves it stopped.
Fill them in and start it:

```bash
sudoedit /etc/thewatcher-agent/TheWatcherAgent.conf
```

```text
THEWATCHER_SERVER=YOUR_SERVER
ENROLLMENT_TOKEN=YOUR_TOKEN
```

```bash
sudo systemctl start thewatcher-agent
```

On Alpine, which uses OpenRC:

```bash
sudo rc-service thewatcher-agent start
```

The service does not start while either placeholder is left. With systemd,
`systemctl status thewatcher-agent` and the journal then say what is missing; with
OpenRC the start command itself does
([ADR-0025](adr/0025-the-linux-packages-install-an-agent-config-to-fill-in.md)).

To do it in one step, for example from a script, give the values in the environment
of the install, or write the config before installing:

```bash
# Linux (an assignment on the command line passes the variable on). Replace the
# quoted text with the tenant's token; the quotes keep the shell from reading it.
sudo THEWATCHER_SERVER=monitor.example.internal ENROLLMENT_TOKEN='paste-the-tenant-token-here' apt install ./thewatcher-agent-debian-12-x86_64.deb
```

`THEWATCHER_SERVER` is a host name or IP address; `ENROLLMENT_TOKEN` is the
enrollment token of the tenant the agent joins (an admin sees it on the
dashboard's Agents page; on the server host, once the server has started,
`sudo -u thewatcher TheWatcherServer --print-enrollment-token --config /etc/thewatcher/TheWatcherServer.conf`
prints the global tenant's). Some package managers do not pass the environment to install scripts. The
setup is safe to repeat, so finish it by running the helper the packages
install, with the same variables (it replaces a config whose placeholders are not
filled in, and no other):

```bash
sudo THEWATCHER_SERVER=monitor.example.internal ENROLLMENT_TOKEN='paste-the-tenant-token-here' /usr/lib/thewatcher/service-setup-agent agent install
# FreeBSD:
sudo env THEWATCHER_SERVER=monitor.example.internal ENROLLMENT_TOKEN='paste-the-tenant-token-here' /usr/local/libexec/thewatcher/service-setup-agent agent setup
```

The token is visible to other users on the host for the moment the command runs,
as any command-line argument is, and enrollment still needs an administrator's
approval in the dashboard.

**Firewall.** The Linux server package opens TCP 5555 and 5556 for every source
in `ufw` or `firewalld` when one is running (in firewalld, the default zone, in the
running and the permanent configuration, with no reload, so runtime-only rules for
other services are kept). A port the firewall already allowed is left as it is. The
package records what it added, and removing it takes back exactly that, in the zone
it used. That is the minimum for agents to connect, but it is wider than most
networks need: narrow the rule to the network your agents are on. The HTTP API port (8080) is never opened; the API listens on
loopback and is published through a reverse proxy. Hosts with another firewall
are left alone: open the ports yourself.

**Logs.** On Linux the services log to `/var/log/thewatcher/TheWatcherServer.log` and
`/var/log/thewatcher-agent/TheWatcherAgent.log` (and to the journal). Packages before
0.13.0 logged beside the config in `/etc`; an upgrade moves those files, and stops a
running service while it does (if it cannot start it again, the next upgrade
tries once more). A log that cannot be moved, for example because `/var/log` is full,
stays in `/etc` with `.earlier` (or `.earlier.2` and so on) added to its name, and the
next upgrade tries again. A unit you replaced, or an `ExecStart` you overrode with
`systemctl edit`, keeps logging beside the config until you add `--log-dir` to it.

**Upgrades.** Install the newer package. An existing config is never changed
and a firewall rule you removed or narrowed is not added back. What happens to
the running service depends on the platform:

- **Linux.** The service restarts only if it was running. A service you stopped
  or disabled stays that way.
- **FreeBSD.** `pkg` ends any process a package script leaves running, so the
  upgrade cannot start the service again, and the package does not stop it either
  (it stops the service only when the package is removed). A running service keeps
  running on the binary it was started from, and the install says how to restart it
  onto the new one: `service thewatcher_agent restart` (`onerestart` for a service you started with `onestart` while `rc.conf` has it
  set to `NO`, which rc.subr refuses a plain `restart` for). `pkg` does that itself with `HANDLE_RC_SCRIPTS=YES` in `pkg.conf`; the
  default is `NO`. A service that was stopped stays stopped: start it with
  `service thewatcher_agent start` (`onestart` for a service `rc.conf` has set to
  `NO`). The setup reads `rc.conf` (and
  `rc.conf.d/<service>`): a value that is already set, even an empty one, is kept,
  and a service you set to `NO` stays down. Run by hand, the helper starts or
  restarts an enabled service.

A package from before 0.10.3 never set the service up, and an install can stop
part way (a full disk, a failed `chown`). On Linux an install writes a marker,
`/var/lib/thewatcher-setup/server.incomplete` (`agent.incomplete` for the agent),
first and removes it last, and the package manager retries a failed install as an
upgrade, so an upgrade that finds no service user, or that marker, sets the service
up as for a first install and keeps whatever it finds. A service user and a config
without the marker (a finished install, or a setup you made by hand) are left alone,
including an agent whose config is not filled in because it was installed without a
server address. The marker is in a directory only root can write, not in the config
directory: the service user owns that one, and a file it could replace with a symlink
would make the upgrade, which runs as root, truncate the file the link names. If you
see the marker, an install did not finish: run the package's setup helper again (see
above).

**Removing a package** stops and disables the service and, for the server, takes
back the ufw or firewalld rules for TCP 5555 and 5556 that the install added (a
rule you narrowed or replaced is a different rule and stays, and a rule already
gone is not an error). The config, the database, the logs and the service user
stay, because they hold the CURVE keys and your data. Installing the package again sets the service up again on RPM, Arch and Alpine
(the package manager reports a new install, so the install steps run) and on
FreeBSD (its `rc.conf` choice is kept). On Debian and Ubuntu, `apt remove` leaves
dpkg's record of the removed version, so the next install counts as an upgrade and
the service stays disabled: enable it with
`sudo systemctl enable --now thewatcher-server` (`thewatcher-agent` for the agent
package).

**Restarts.** The server is restarted after a failure on every platform it
runs on. The
agent is restarted after a failure by systemd and by the Windows service recovery
actions. A `DISCONNECT` command from the server ends the agent on purpose, and
OpenRC's `supervise-daemon` and FreeBSD's `daemon -r` restart a process however it
exits, which would undo it, so Alpine and FreeBSD do not supervise the agent at
all: a crashed agent stays down there until started again.

**Other distros.** Packages exist only for the distros in the
[release list](releases.md). Elsewhere, build from source and write the service
definition yourself.

### Building and running by hand

The [Linux Installation Guide](linux-installation.md) and the
[Windows Installation Guide](windows-installation.md) walk through the same setup
step by step, including doing it by hand for a build from source.


Typical config paths:

```text
/etc/thewatcher/TheWatcherServer.conf
~/.config/thewatcher/TheWatcherAgent.conf
```

For daemon deployments, prefer explicit config paths owned by the service user
and pass `--config <path>` in the service definition. To create the first config
the way the packages do, run `TheWatcherServer --init-config --config <path>` or
`TheWatcherAgent --init-config --config <path> --server-host <host>`; see
[Configuration](configuration.md#creating-the-first-config).

## Network Ports

Defaults:

- `5555/tcp`: ZeroMQ agent data, heartbeats, command ACKs, and config refresh.
- `5556/tcp`: ZeroMQ enrollment.
- `8080/tcp`: HTTP REST API.
- `5173/tcp`: Vite dashboard dev server.

Agents connect outbound to the server. The server does not initiate network
connections to agents.
