# Linux Installation Guide

A complete walk-through for installing and configuring the TheWatcher server
and agent on Linux with systemd. The server runs on one host; the agent runs on
every host you want to monitor (the server host included, if you want it
monitored).

Related guides: [Windows](windows-installation.md),
[Reverse proxy for the dashboard](reverse-proxy.md), every option in
[Configuration](configuration.md), and package details in
[Rolling Release](releases.md).

The unit files below use systemd. On Alpine (OpenRC) or another supervisor, run
the same command lines as the same users under that supervisor. FreeBSD has no server, only the
C++ agent; see [Installation](installation.md#linux-and-bsd).

> **Packages set the service up (0.10.3 and later).** Installing a server package
> creates the service user, the private config directory and the config, installs
> the systemd unit (OpenRC on Alpine), enables and starts the service and opens
> ports 5555 and 5556 in a running `ufw` or `firewalld`; see
> [Installing a package](installation.md#installing-a-package). An agent package
> does the same **when it is told the server's address** (`THEWATCHER_SERVER`, and
> `ENROLLMENT_TOKEN`, the enrollment token of the tenant the agent joins, in the
> environment of the install).
> Without an address it enables the service but does not start it, and installs
> `/etc/thewatcher-agent/TheWatcherAgent.conf` with a placeholder for each of the
> two: replace them, then `sudo systemctl start thewatcher-agent`. After a package install, skip the rest of the manual steps (2.1 to 2.4,
> 3.1 and 3.3) and use this guide to check the result, edit the config, approve
> agents and troubleshoot. The manual steps are for a build from source, or to finish
> a reinstall after `apt remove` on Debian or Ubuntu, which needs
> `systemctl enable --now thewatcher-server` (see "Removing a package" in
> [Installation](installation.md#installing-a-package)). On a host
> without a running init system (a container, a chroot, an image build) the package
> has already done them, and they would fail there (the user exists, `systemctl`
> has nothing to talk to): the service is enabled and starts at the next boot, or
> start it by hand once an init system runs.

## What talks to what

| Port | Where | Who connects | Purpose |
| --- | --- | --- | --- |
| `5555/tcp` | server | agents (outbound from the agent) | Encrypted metrics, heartbeats, commands |
| `5556/tcp` | server | agents | Enrollment (plaintext, one request per attempt) |
| `8080/tcp` | server | the dashboard or your reverse proxy | REST API, plain HTTP |

The agent only makes outbound connections, so it needs no inbound firewall
rule. The server never dials an agent.

## 1. Install the packages

Download the package for your distro and CPU from the rolling release and
install it, as described in [Rolling Release](releases.md#installing). The
server package carries the dashboard bundle; the agent package carries only the
agent.

```bash
# Server host (Debian 12 shown)
sudo apt install ./thewatcher-server-debian-12-x86_64.deb

# Every monitored host
sudo apt install ./thewatcher-agent-debian-12-x86_64.deb
```

The packages install:

| Item | Path |
| --- | --- |
| Server binary | `/usr/bin/TheWatcherServer` |
| Agent binary | `/usr/bin/TheWatcherAgent` |
| Dashboard bundle (server package) | `/usr/share/thewatcher/dashboard` |

From 0.10.3 the packages also create the service user, the private config
directory and the config, install the systemd unit (OpenRC script on Alpine) and
enable the service, as the note above says. The manual steps below (2.1 to 2.4
and 3.1 to 3.3) are for a source build. If you built from source, copy the
binaries to `/usr/local/bin` and replace `/usr/bin` with `/usr/local/bin` in the
unit files below.

Check the install:

```bash
TheWatcherServer --version
TheWatcherAgent --version
```

## 2. Install the server

### 2.1 Create the service user and directories

The server refuses to start when its config directory is writable by anyone
other than its owner (see [Config directory permissions](configuration.md#config-directory-permissions)),
so give the directory to the service user and keep it `0700`.

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin thewatcher

# Config and key material: private to the service user
sudo install -d -m 0700 -o thewatcher -g thewatcher /etc/thewatcher

# SQLite database
sudo install -d -m 0750 -o thewatcher -g thewatcher /var/lib/thewatcher
```

The unit below makes the log directory, `/var/log/thewatcher`. Without `--log-dir`
the server writes its log file next to the config file.

### 2.2 Generate the config with a first run

Let the server create its own config. The generated file contains a CURVE key
pair, and a config with no key pair makes the server run **without** encryption
on the agent data port. Do not write the file by hand.

```bash
# Starts, writes the config and, beside it, the password for the first dashboard
# sign-in (step 2.6), then is stopped by SIGTERM after 5 seconds.
# `timeout` itself reports 124 when it had to stop the command; that is expected.
sudo -u thewatcher timeout 5 /usr/bin/TheWatcherServer --config /etc/thewatcher/TheWatcherServer.conf
sudo cat /etc/thewatcher/TheWatcherServer.conf
```

### 2.3 Edit the config

Open `/etc/thewatcher/TheWatcherServer.conf` as root and change the lines below,
leaving `SERVER_PUBLIC_KEY` and `SERVER_SECRET_KEY` as generated.

```text
# The API is plain HTTP. With a reverse proxy on this host, listen on loopback
# only; without one, restrict it with the firewall instead.
API_HOST=127.0.0.1
API_PORT=8080

# Keep the database out of the config directory.
DB_PATH=/var/lib/thewatcher/thewatcher.db

# Only with a reverse proxy: the proxy address(es) whose X-Real-IP /
# X-Forwarded-For headers are believed for login throttling.
TRUSTED_PROXIES=127.0.0.1,::1
```

Leave `BIND_ADDRESS=tcp://*:5555` and `ENROLLMENT_ADDRESS=tcp://*:5556` unless
the server has several interfaces and you want to pin one. For PostgreSQL
instead of SQLite, see `DB_TYPE` and `POSTGRES_DSN` in
[Configuration](configuration.md) and [High availability](ha-topology.md).

### 2.4 Create the systemd unit

`/etc/systemd/system/thewatcher-server.service`:

```ini
[Unit]
Description=TheWatcher server
Documentation=https://github.com/OMG-Software/TheWatcher
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=thewatcher
Group=thewatcher
ExecStart=/usr/bin/TheWatcherServer --config /etc/thewatcher/TheWatcherServer.conf --log-dir /var/log/thewatcher
LogsDirectory=thewatcher
LogsDirectoryMode=0750
# The server exits 1 on a startup or fatal runtime failure, 0 on SIGTERM.
Restart=on-failure
RestartSec=5

# Hardening: besides its log, the server writes only its config directory and database.
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/etc/thewatcher /var/lib/thewatcher

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now thewatcher-server
sudo systemctl status thewatcher-server
sudo journalctl -u thewatcher-server -n 50
```

The log should show the config path, the public key and `Running`.

### 2.5 Open the firewall

Allow the agent ports from your monitored network only, not from everywhere.
Do not open `8080` when a reverse proxy on the same host reaches it over
loopback.

A package install already allows `5555/tcp` and `5556/tcp` from any source in a
running ufw or firewalld (the default zone). Add the restricted rules, then remove
those broad ones, or the restriction does nothing. Removing the package takes back
only the rules it added, so a rule you changed is left alone.

```bash
# ufw (Debian, Ubuntu)
# Each broad rule is deleted only after its restricted replacement was added.
for port in 5555 5556; do
  sudo ufw allow from 10.0.0.0/8 to any port "$port" proto tcp &&
    sudo ufw delete allow "$port/tcp" ||
    echo "port $port: not changed, check the rule" >&2
done

# firewalld (Fedora, Rocky, openSUSE): each rule goes into the running firewall and the
# permanent configuration, so no reload is needed (a reload would also drop runtime-only
# rules you added for other services). Removing a port that is not there only warns.
for port in 5555 5556; do
  for scope in "" "--permanent"; do
    # The broad port is removed only if the restricted rule was added.
    sudo firewall-cmd $scope --add-rich-rule="rule family=\"ipv4\" source address=\"10.0.0.0/8\" port port=\"$port\" protocol=\"tcp\" accept" &&
      sudo firewall-cmd $scope --remove-port="$port/tcp" ||
      echo "port $port ($scope): not changed, check the rules" >&2
  done
done
```

On SELinux hosts (Fedora, Rocky) a denial shows up as an AVC message. Read it
with `sudo ausearch -m avc -ts recent` and add a targeted rule or port label
instead of disabling SELinux.

### 2.6 Check the API and sign in

```bash
curl -i http://127.0.0.1:8080/api/agents
```

`401 Unauthorized` means the API is up and wants a session. Serve the dashboard
through a reverse proxy with HTTPS ([Reverse proxy](reverse-proxy.md)) and sign
in as `thewatcher`. The server generated that account's password when it created
its database in step 2.2 and wrote it beside the config (the server packages
print it at the end of the install instead):

```bash
sudo cat /etc/thewatcher/initial-admin-password.txt
```

The first sign-in asks you to choose a new password, and the server deletes that
file once you have changed it
([ADR-0016](adr/0016-the-first-admin-password-is-generated-and-shown-at-install.md)). Browsers will not keep the `Secure`
session cookie over plain HTTP, so sign-in only works through HTTPS (or
`localhost`).

## 3. Install the agent

Repeat this on every monitored host.

### 3.1 Create the service user and directory

The agent rewrites its config file after enrollment (it saves the server key
and its own identity), so its directory must be writable by the agent user. If
the agent shares a host with the server, use a separate directory and user: the
server directory is private to the server user.

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin thewatcher-agent
sudo install -d -m 0700 -o thewatcher-agent -g thewatcher-agent /etc/thewatcher-agent
```

### 3.2 Write the config

`/etc/thewatcher-agent/TheWatcherAgent.conf` (owner `thewatcher-agent`, mode
`0600`):

```text
THEWATCHER_SERVER=monitor.example.internal
# The enrollment token of the tenant this agent joins (an admin sees it on the
# dashboard's Agents page):
ENROLLMENT_TOKEN=<the tenant's token>
```

```bash
sudo install -m 0600 -o thewatcher-agent -g thewatcher-agent /dev/null /etc/thewatcher-agent/TheWatcherAgent.conf
sudoedit /etc/thewatcher-agent/TheWatcherAgent.conf
```

`THEWATCHER_SERVER` is a host name or IP address; the agent derives
`tcp://<host>:5555` and `tcp://<host>:5556` from it. The agent generates its
`AGENT_ID` and CURVE key pair on first start and learns the server's public key
when you approve it, so those lines do not belong in the file. Each tenant has
its own enrollment token, kept in the database and not in the server config. The
global tenant's is on the server host with
`sudo -u thewatcher /usr/bin/TheWatcherServer --print-enrollment-token --config /etc/thewatcher/TheWatcherServer.conf`,
once the server has started. See
[ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md). Other options
(intervals, log level, explicit endpoints) are in
[Configuration](configuration.md#agent-config).

If you need the agent to watch log files, set `LOG_ALLOWED_DIRS` in the unit
(see below); without it log monitoring of files is disabled. To watch the
systemd journal, set `LOG_ALLOWED_JOURNAL_UNITS` to the units it may read and
add the `systemd-journal` group, which lets the agent's user read the journal,
including the files of services that run as an ordinary user; without them
journal monitoring is disabled. See
[Configuration](configuration.md#journal-and-event-log-monitors).

### 3.3 Create the systemd unit

`/etc/systemd/system/thewatcher-agent.service`:

```ini
[Unit]
Description=TheWatcher agent
Documentation=https://github.com/OMG-Software/TheWatcher
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=thewatcher-agent
Group=thewatcher-agent
ExecStart=/usr/bin/TheWatcherAgent --config /etc/thewatcher-agent/TheWatcherAgent.conf --log-dir /var/log/thewatcher-agent
LogsDirectory=thewatcher-agent
LogsDirectoryMode=0750
Restart=on-failure
RestartSec=5

# Optional: allow the log monitor to read these directories and journal
# units. The user also needs read access: to the files (for example
# SupplementaryGroups=adm) and, for the journal, the systemd-journal group.
#Environment=LOG_ALLOWED_DIRS=/var/log
#Environment=LOG_ALLOWED_JOURNAL_UNITS=nginx.service,sshd.service
#SupplementaryGroups=adm systemd-journal

# Hardening: besides its log, the agent writes only its own config directory.
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/etc/thewatcher-agent

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now thewatcher-agent
sudo journalctl -u thewatcher-agent -n 50
```

### 3.4 Approve the agent

The agent enrolls and then keeps retrying until an operator approves it.

1. Sign in to the dashboard.
2. Open **Pending Enrollments** and check that the host name and address are
   the machine you expect. Enrollment is trust-on-first-use; the tenant's
   enrollment token only lets a host ask, and you decide here.
3. Approve it and assign a group.
4. Within a few seconds the agent writes `SERVER_PUBLIC_KEY` and
   `SERVER_PUBLIC_KEY_FINGERPRINT` into its config, reconnects over CURVE and
   appears under Monitoring and Agents.

## 4. Operate

| Task | Command |
| --- | --- |
| Status | `systemctl status thewatcher-server` / `thewatcher-agent` |
| Restart after a config change | `sudo systemctl restart thewatcher-server` |
| Follow the log | `sudo journalctl -fu thewatcher-server` |
| Log file | `/var/log/thewatcher/TheWatcherServer.log`, `/var/log/thewatcher-agent/TheWatcherAgent.log` |
| Raise log detail | `LOG_LEVEL=debug` in the config, then restart |

**Upgrade.** Install the newer package over the old one and restart the
service. Config, keys and the database are not part of the package, so they are
kept. Upgrading the server from a release before 0.13.0 needs a new
database and the agents approved again: follow
[Upgrading to 0.13.0](installation.md#upgrading-to-0130-from-an-earlier-release).

```bash
sudo apt install ./thewatcher-server-debian-12-x86_64.deb
sudo systemctl restart thewatcher-server
```

**Back up** the config and the database together. The server config holds the
CURVE secret key: restoring a database with a new key pair means every agent
must be re-enrolled. The backup contains that key, so keep it owner-only.

- **SQLite (the default).** Copying the database while the server writes to it
  can give a backup that will not restore, and the database can have `-wal` and
  `-shm` companion files. Stop the server, copy both directories, start it.
  The archive holds the secret key, so it goes into a root-only directory,
  and `install -m 0600` creates the file empty with that mode (replacing any
  earlier file of the same name) before `tar` writes into it:

  ```bash
  sudo install -d -m 0700 /var/backups/thewatcher
  sudo systemctl stop thewatcher-server
  sudo sh -c 'f=/var/backups/thewatcher/thewatcher-$(date +%F).tar.gz; install -m 0600 /dev/null "$f" && tar -C / -czf - etc/thewatcher var/lib/thewatcher > "$f"'
  sudo systemctl start thewatcher-server
  ```

- **PostgreSQL (`DB_TYPE=postgres`).** The data lives in the PostgreSQL server,
  not in `/var/lib/thewatcher`, so the commands above do not cover it. Back up
  the database named by `POSTGRES_DSN` as well (the server can keep running),
  and restore into an empty database with the server stopped:

  ```bash
  pg_dump --format=custom --file=thewatcher.dump "<POSTGRES_DSN>"
  pg_restore --dbname="<POSTGRES_DSN>" --clean --if-exists thewatcher.dump
  ```

**Uninstall.**

```bash
sudo systemctl disable --now thewatcher-agent
sudo rm /etc/systemd/system/thewatcher-agent.service
sudo apt remove thewatcher-agent          # or dnf/zypper/apk/pacman equivalent
```

Package removal leaves config and data in place. Delete `/etc/thewatcher*`,
`/var/lib/thewatcher` and the service users yourself if you want them gone.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Server exits at start naming a directory and a reason | The config directory (or one above it) is writable by another user. `sudo chown thewatcher:thewatcher /etc/thewatcher && sudo chmod 700 /etc/thewatcher`. |
| `Address already in use` | Something else holds `5555`, `5556` or `8080`: `sudo ss -ltnp`. Change `BIND_ADDRESS`, `ENROLLMENT_ADDRESS` or `API_PORT`. |
| Agent stays pending forever | Nobody approved it, or the server refuses its token. The server log says `Enrollment rejected: unknown enrollment token` or `no enrollment token`, and the agent keeps retrying. Copy the token from the dashboard's Agents page into the agent's `ENROLLMENT_TOKEN` (a regenerated token replaces the old one) and restart it. |
| Agent cannot reach the server | `nc -vz monitor.example.internal 5555` and `5556` from the agent host; check the firewall. |
| Agent log says the enrollment reply has no key | The server runs without CURVE because its config has no key pair. Step 2.2 does not repair this: it loads an existing config as it is and generates keys only when there is no file. Stop the server, move the config aside (`sudo mv /etc/thewatcher/TheWatcherServer.conf /etc/thewatcher/TheWatcherServer.conf.bak`), run the step 2.2 command to generate a new one, reapply the settings from 2.3, and start the server. If you have a backup of the original config, restore its `SERVER_PUBLIC_KEY` and `SERVER_SECRET_KEY` into the new file instead of keeping new keys, and agents carry on. With new keys, an agent that already pinned the old key rejects the new one: delete `SERVER_PUBLIC_KEY` and `SERVER_PUBLIC_KEY_FINGERPRINT` from its `TheWatcherAgent.conf` and restart it, and it enrolls again and learns the new key (approve it again if it shows as pending). Do not use `--insecure` as a fix. |
| Dashboard signs you out at once or every save fails with 403 | Not using HTTPS, or the proxy is not forwarding `Host` and `X-Forwarded-Proto`. See [Reverse proxy](reverse-proxy.md#troubleshooting). |
