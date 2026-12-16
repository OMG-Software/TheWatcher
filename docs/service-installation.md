# Service Installation

This is the focused Windows Service Control Manager command reference. Full
operator setup is in [Installation](installation.md), [Configuration](configuration.md),
and [Running](running.md).

For packaged Windows installs, use `packaging\windows\TheWatcher.iss` with
Inno Setup. The installers run the same service install/uninstall commands
shown below, and they also create the config, set the service to restart after
a failure and start it, so after running one nothing is left to do by hand; see
[Installation](installation.md#windows-exe-installers). Use the commands below
only for a zip of the binaries or a build from source.

The server and agent run in foreground mode by default. Use the service flags
only when installing or running under Windows Service Control Manager.

## Server Service

Install:

```powershell
.\target\release\TheWatcherServer.exe --install-service --config C:\ProgramData\TheWatcher\TheWatcherServer.conf
```

A relative `--config` path is stored as the absolute path it names from the
directory you install from, because the service starts in the system
directory. The same holds for the agent.

Start and stop:

```powershell
sc.exe start TheWatcherServer
sc.exe stop TheWatcherServer
```

Uninstall:

```powershell
.\target\release\TheWatcherServer.exe --uninstall-service
```

The installed command line runs the same executable with `--service`. A `--log-level` given
at install time is forwarded to the service command line. Every
argument is quoted following the Windows `CommandLineToArgvW` rules, so paths
that end in a backslash or contain quotes reach the service unchanged.

## Agent Service

Create or edit `C:\ProgramData\TheWatcher\TheWatcherAgent.conf`:

```text
THEWATCHER_SERVER=<server-host-or-ip>
```

The agent learns `SERVER_PUBLIC_KEY` and `SERVER_PUBLIC_KEY_FINGERPRINT` from
the approved enrollment response and persists them. Add those values manually
only when pre-pinning a known server identity before first enrollment.

Install:

```powershell
.\builddir-release\agent\TheWatcherAgent.exe --install-service --config C:\ProgramData\TheWatcher\TheWatcherAgent.conf
```

You can also pass overrides at install time. They are added to the service
command line, so they apply each time the service starts, but they are not
written to the config file:

```powershell
.\builddir-release\agent\TheWatcherAgent.exe --install-service --config C:\ProgramData\TheWatcher\TheWatcherAgent.conf --server tcp://monitor.local:5555 --enrollment tcp://monitor.local:5556
```

Start and stop:

```powershell
sc.exe start TheWatcherAgent
sc.exe stop TheWatcherAgent
```

Uninstall:

```powershell
.\builddir-release\agent\TheWatcherAgent.exe --uninstall-service
```

## Multiple Instances

Use `--service-name <name>` consistently with install, service mode, and
uninstall:

```powershell
.\builddir-release\agent\TheWatcherAgent.exe --install-service --service-name TheWatcherAgentLab --config C:\ProgramData\TheWatcher\lab-agent.conf
sc.exe start TheWatcherAgentLab
.\builddir-release\agent\TheWatcherAgent.exe --uninstall-service --service-name TheWatcherAgentLab
```

## Logs

Runtime logs are written beside the selected config file:

```text
C:\ProgramData\TheWatcher\TheWatcherServer.log
C:\ProgramData\TheWatcher\TheWatcherAgent.log
```

## Non-Windows

The service flags return an explanatory error outside Windows. Linux and BSD
service management should be handled by the host init system, such as systemd,
rc.d, or another supervisor, using normal foreground mode and explicit
`--config` paths. The server runs on Linux and Windows only; on FreeBSD and the
other BSDs only the C++ agent exists, so there is no server to supervise there.

The [rolling-release packages](releases.md) do this for you: they install a
systemd unit, OpenRC script or rc.d script, create the service user and the
config, and enable and start the service; see
[Installation](installation.md#installing-a-package). For a build from source,
create the first config with `--init-config`
([Creating the first config](configuration.md#creating-the-first-config)) and
use the files under `packaging/linux/systemd` and `packaging/linux/openrc` as
the service definitions for the server and the agent, and `packaging/freebsd`
for the FreeBSD agent.
The [Linux Installation Guide](linux-installation.md) walks through doing the same
by hand.

