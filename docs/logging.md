# Logging

The C++ agent uses `common/SingleLog.hpp` directly. Do not add a wrapper
around `SingleLog`; it is intended to be included and used as-is. The Rust
server and the Rust agent log through the `log` crate macros into
`thewatcher::logging` (`common-rs/thewatcher/src/logging.rs`), a port of
`SingleLog` that writes the same file format; there is no wrapper there
either.

## Log Locations

The Linux packages log to `/var/log`:

```text
/var/log/thewatcher/TheWatcherServer.log
/var/log/thewatcher-agent/TheWatcherAgent.log
```

Their service definitions choose that with `--log-dir <path>`, which names the
directory of the log file. It must exist and be writable by the service user.
Without the option, in the foreground and as a Windows or FreeBSD service, logs go
beside the active config file:

```text
server config: <config-directory>\TheWatcherServer.conf
server log:    <config-directory>\TheWatcherServer.log

agent config:  <config-directory>\TheWatcherAgent.conf
agent log:     <config-directory>\TheWatcherAgent.log
```

When a config path has no parent directory, logs are written to the current
working directory.

Recommended Windows service locations:

```text
C:\ProgramData\TheWatcher\TheWatcherServer.log
C:\ProgramData\TheWatcher\TheWatcherAgent.log
```

## Levels

Each binary configures its own logging before runtime work begins:

- console logging at `INFO`;
- file logging at `INFO` by default, set with `LOG_LEVEL` in the config or
  `--log-level <level>` on the command line (the command line wins). Levels
  are `trace`, `debug`, `info`, `notice`, `warning`, `error`, `critical` and
  `off`. `TRACE` writes an entry for every function and every heartbeat, so use
  it only while diagnosing a problem;
- live file flushing every 100 trace, debug, or info file entries;
- immediate file flushing for notice, warning, error, and critical entries.

Until the config file is read, the file level is `INFO` (or the
`--log-level` value). The config's `LOG_*` values apply as soon as it loads.

`TheWatcherServer` and `TheWatcherAgent` build a
`thewatcher::logging::LogSettings` (`common/log_settings.hpp` in C++,
`thewatcher::log_settings` in Rust) from the config and apply it to the
logger before runtime work begins. The C++ agent calls `SetFileLogLevel(...)`,
`SetLogRotation(...)` and `SetLogFilePath(...)` on `SingleLog::GetInstance()`
from its `main.cpp`; the Rust server does the equivalent in `app.rs`.

## Append And Rotation

The log file is opened in append mode, so restarting a process, including after
a crash, keeps the earlier entries.

The file is rotated by size. When the next entry would take it above
`LOG_MAX_SIZE_MB`, `<log>` becomes `<log>.1`, `<log>.1` becomes `<log>.2`, and
so on up to `LOG_MAX_FILES`; the oldest file is deleted. Entries are never
split across files. Defaults are 10 MiB and 5 backups, so the log uses at most
about 60 MiB per binary. Set `LOG_MAX_SIZE_MB=0` to turn rotation off, and
`LOG_MAX_FILES=0` to keep no backups (the file is emptied at the limit).
If a rotation fails (for example the directory does not allow renaming the
file), the live log is never truncated: the logger keeps appending, writes a
`Log rotation failed` warning, and retries after another full size limit has
been written.
Example:

```text
LOG_LEVEL=info
LOG_MAX_SIZE_MB=10
LOG_MAX_FILES=5
```

## Macros

In C++ (the agent), runtime log writes should use the macros provided by
`SingleLog.hpp`:

```cpp
LOG_INFO("Agent started");
LOGF_DEBUG("Queued command id=%s type=%u", command_id.c_str(), type);
LOG_WARNING("Enrollment stopped before approval");
```

Use `LOG_` macros for literal or already-built strings. Use `LOGF_` macros
when formatting values. In Rust, use `log::trace!`, `debug!`, `info!`, `warn!`
and `error!` (`NOTICE` and `CRITICAL` entries are written through
`Logger::write`, which the audit log and fatal startup failures use).

`LOG_FUNCTION_TRACE` creates a scope logger that emits entry and exit trace
messages. Use it on lifecycle, setup, config, and infrequent control-flow
functions. Avoid it in hot loops and per-frame handlers. Collector update
methods use one scope trace per collection cycle and concise trace/debug
summary lines so operators can see whether collection is running without logging
every mount, process, sensor, or network interface as a separate normal-path
entry.

## Collector Diagnostics

Collectors write file-level `TRACE` and `DEBUG` diagnostics through the same
agent logger:

- CPU logs unsupported platforms, missing valid samples, and usage summaries.
- Memory logs unavailable OS APIs or `/proc/meminfo` and usage summaries.
- Disk logs mount counts after each update.
- Network logs interface counts on supported platforms and unsupported-platform
  notices otherwise.
- Process logs discovered and reported process counts.

The agent also logs a collected metrics summary after each collection cycle,
including host, platform, uptime, CPU usage, memory usage, and disk, network,
and process counts. The agent logs queued and sent frame details
for metrics, config requests, heartbeat frames, and command acknowledgements.

The server logs every decoded inbound agent frame with identity, frame type,
payload size, and frame timestamp. Metric frames include decoded CPU, memory,
disk, network, process, host, platform, and uptime summaries before
the metrics are stored. Heartbeat frames include the agent id and heartbeat
timestamp.

## Startup Diagnostics

Server foreground mode waits for the server worker thread to report startup
success before logging:

```text
Running. Press Ctrl+C to stop.
```

If ZeroMQ binding, CURVE setup, API startup, or another startup step fails, the
server logs a critical `Startup failed: ...` message and exits non-zero.

## Useful Commands

```powershell
Get-Content C:\ProgramData\TheWatcher\TheWatcherServer.log -Tail 100
Get-Content C:\ProgramData\TheWatcher\TheWatcherAgent.log -Tail 100
```

Search for enrollment:

```powershell
Select-String -Path C:\ProgramData\TheWatcher\TheWatcherServer.log -Pattern "New agent|pending|approved|rejected"
```

Search for agent runtime errors:

```powershell
Select-String -Path C:\ProgramData\TheWatcher\TheWatcherAgent.log -Pattern "Fatal|error|warning"
```

## Service Mode

Windows service mode uses the same log path rules as foreground mode. Always
install services with `--config <path>` so logs land in a stable writable
directory.

## CLI Output

The `--help`, `--genkey`, `--install-service`, and `--uninstall-service`
commands keep concise console output for scripting and operator feedback.
Runtime diagnostics go through the logger.

## Audit Log

Authentication and authorization events are written to the server log at
`NOTICE` level as single-line `key=value` messages that start with `AUDIT`
(after the SingleLog prefix), so they are flushed immediately and can be
filtered with one search:

```text
2026-11-27 21:57:25.107 +0000  <NOTICE>  audit:  AUDIT event=login outcome=failure user="alice" source=203.0.113.7
2026-11-27 21:57:25.206 +0000  <NOTICE>  audit:  AUDIT event=permission_denied outcome=denied user="bob" source=203.0.113.9 target="PUT /api/users/1/disable"
```

Each line starts with the usual log prefix (timestamp, level and the
emitting function), then `AUDIT` and the fields, so `Select-String` or `grep`
for `AUDIT event=` finds them.

Events: `login` (`success`, `failure`, `locked_out`), `logout`,
`permission_denied` (every HTTP 403), `user_create`, `user_disable`,
`user_enable`, `user_delete`, `group_member_add`, `group_member_remove`,
`password_change` (`success`, `failure` for a wrong current password,
`locked_out` when throttled), `session_revoke`, `tenant_create`,
`tenant_rename`, `tenant_suspend`, `tenant_resume` and `tenant_delete`. Fields
are the acting `user`, the client `source` address (as resolved for login
throttling, see `TRUSTED_PROXIES`) and, where relevant, the `target`. When a
user of the global tenant acts in another tenant (the `X-TheWatcher-Tenant`
header), the line ends in `tenant=<id>`, the tenant acted in; a 403 for a
tenant named in the header records that tenant the same way.
Usernames and other client-supplied values have control characters, quotes
and backslashes replaced with `?` and are truncated, so they cannot forge
lines. Passwords and session tokens are never logged.

The audit trail shares the server log file (and its rotation and retention)
rather than a separate file or database table. Ship the log to a remote
collector if you need tamper resistance.

The log file is opened for appending, so a restart keeps the earlier audit
entries, but rotation deletes the oldest file once `LOG_MAX_FILES` is reached.
Ship the log to a remote collector, or copy it, if you need to keep the trail
longer.

## Untrusted Text In Logs

The server logs strings that agents and enrollment requests supply (agent
ids, hostnames, mount points, interface and process names, log-match paths,
indicator names and command ACK text). Each one passes through
`thewatcher::text_safety::sanitize_log_text`
(`common-rs/thewatcher/src/text_safety.rs`) first:
control characters (including CR, LF and ESC), the Unicode line separators
U+0085, U+2028 and U+2029, and invalid UTF-8 bytes become `?`, and the text is
cut to 64 bytes without splitting a character. A host cannot start a fake log
line or inject terminal escapes. New code that logs peer-supplied text must
use the same function.

The log writer is a second line of defence: every entry is written as one
line, with any control character or Unicode line separator left in its module
or message written as an escape (`\n`, `\r`, `\u{1b}`, `\u{2028}`). Text that
a client chose and that is logged without the sanitiser, such as a request
path or a silence's indicator, is also quoted in the message, so it cannot
pass for a field of its own. The agent's log is written the same way.
