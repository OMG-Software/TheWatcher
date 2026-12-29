# Agent Collector Contract

Collectors are the agent-side modules that populate one shared
`SystemMetrics` snapshot before the agent sends it to the server.

## Interface

All collectors inherit from `thewatcher::agent::Collector` in
`agent/collectors/collector.hpp`:

```cpp
std::string_view name() const noexcept;
void update(SystemMetrics& metrics);
```

`name()` returns a stable diagnostic identifier. `update(SystemMetrics&)`
mutates the provided snapshot in place.

The Rust agent ([Rust agent](rust-agent.md)) has the same contract in the
`thewatcher::collectors::Collector` trait
(`common-rs/thewatcher/src/collectors/mod.rs`), with one module per collector
in the same directory:

```rust
fn name(&self) -> &'static str;
fn update(&mut self, metrics: &mut SystemMetrics) -> anyhow::Result<()>;
```

An `Err` is logged, and the other collectors still run and the snapshot is
still sent. In the C++ agent an exception from one collector ends the pass and
no snapshot is sent. Both agents fill the same fields with the same values; the
deliberate differences are listed in
[Rust agent](rust-agent.md#differences-from-the-c-agent).

## Current Collectors

| Collector | Files | Metrics fields |
| --- | --- | --- |
| CPU | `cpu_collector.hpp/.cpp` | `metrics.cpu` |
| Memory | `memory_collector.hpp/.cpp` | `metrics.memory` |
| Disk | `disk_collector.hpp/.cpp` | `metrics.disks` |
| Process | `process_collector.hpp/.cpp` | `metrics.top_processes` |
| Network | `network_collector.hpp/.cpp` | `metrics.networks` |
| Logins | `login_collector.hpp/.cpp` | `metrics.logins` |

Temperature collection is intentionally not built. The `metrics.temperatures`
field remains in `SystemMetrics` so older agents and stored rows can still be
decoded, but current agents do not populate it and the status engine does not
raise temperature alerts.

On Windows, the network collector reports IP Helper adapters that line up with
`ipconfig` output. Lower-layer devices such as packet schedulers, WFP native MAC
layer filters, Hyper-V virtual switch plumbing, 6to4/tunnel adapters, and bridge
devices are filtered before metrics are emitted.

### Network collector fields

- Rates (`bytes_*_per_sec`, `packets_*_per_sec`) are the counter growth since
  the previous sample divided by the elapsed time. A counter that goes
  backwards was reset, and what it now holds is used as the growth. The first
  sample of an interface reports 0.
- `errors_in`, `errors_out`, `drops_in` and `drops_out` are the **change since
  the previous sample**, not totals since boot (0 on the first sample).
- `is_up` is the link state: `IFF_UP` and `IFF_RUNNING` on Linux and BSD, an
  operational `OperStatus` on Windows.
- `is_loopback` is set from `IFF_LOOPBACK` (Linux/BSD) or the software
  loopback interface type (Windows).
- `ip_address` is the primary address: global IPv4, else global IPv6, else a
  link-local one. `mac_address` is empty when the interface has no six-byte
  hardware address.
- Linux uses `getifaddrs` (flags, addresses, MAC via `AF_PACKET`) plus
  `/proc/net/dev` (64-bit counters). FreeBSD, OpenBSD, NetBSD and DragonFly use
  `getifaddrs` with the `AF_LINK` `if_data` counters; BSD reports input queue
  drops only (`drops_out` is 0). Windows uses `GetIfEntry2` (`MIB_IF_ROW2`),
  whose octet and packet counters are 64-bit; packet counts include
  non-unicast packets.
- The server's default evaluation (no explicit network config) skips
  loopback, pseudo devices (`lo`, `lo0`, `pflog0`, `pfsync0`, `enc0`, Windows
  loopback/6to4/ISATAP/Teredo) and interfaces that are down. An interface named
  in the collector config is always evaluated, and a down one is red.

### CPU and memory collector behaviour

- `CpuCollector` takes a baseline tick sample in its constructor. The first
  `update()` waits until that baseline is at least 100 ms old, so a new or
  restarted collector reports a real usage value instead of 0%. An `update()`
  less than 100 ms after the previous sample reports the previous result.
  Tick sources: `/proc/stat` (Linux), `GetSystemTimes` (Windows),
  `kern.cp_time`/`kern.cp_times` (FreeBSD), `KERN_CPTIME`/`KERN_CPTIME2`
  (OpenBSD), `kern.cp_time` (NetBSD). Load averages come from `/proc/loadavg`
  or `getloadavg`. `cpu_percent_from_delta()` returns 0 for counters that
  did not advance or went backwards.
- `MemoryCollector` never lets a subtraction wrap (`saturating_sub`,
  `swap_usage_from_used`, `swap_usage_from_free`). Swap always satisfies
  `used + free == total`, and a host with no swap reports 0/0/0. Swap
  sources: `/proc/meminfo` (Linux), the page files via `EnumPageFilesW`
  (Windows), `vm.swap_info` (FreeBSD), `struct uvmexp` (OpenBSD) and
  `struct uvmexp_sysctl` (NetBSD). DragonFly reports no swap.
  OpenBSD and NetBSD code is written against the man pages and not yet
  compiled in CI.

The agent also fills static system fields in `Agent::fill_static_info()`:

```text
os_name
os_version
hostname
platform
uptime_seconds
```

## Collector Rules

- A collector owns any previous-sample state needed for rate calculations.
- A collector should replace its full vector field each update unless it is
  intentionally merging values.
- A collector must not send frames or talk to the server directly.
- A collector should avoid throwing for ordinary missing platform data. Prefer
  empty vectors or zero values when a metric is unavailable.
- Platform-specific implementations must keep Windows, Linux, and BSD builds
  compiling.
- Keep field names stable. Dashboard and API users consume these JSON names.

## Runtime Settings

The current runtime settings are:

- `collection_interval`: seconds between periodic metrics submissions. Valid
  range is 1 to 3600 seconds.
- `heartbeat_interval`: seconds between heartbeat frames. Valid range is 1 to
  60 seconds. The default is 5 seconds.
- `process_limit`: number of top processes captured by `ProcessCollector`.
  Valid range is 1 to 1000.
- `collector_config`: per-agent collector thresholds, enabled fixed disks,
  enabled network interfaces, process watches, the logged-in users monitor, and
  consecutive-reading counts.

The server persists these settings and returns them to the agent in
`CONFIG_UPDATE` after the agent sends `CONFIG_REQUEST`. Collection interval is
only for collector snapshots; heartbeat interval is configured separately.

`collector_config` is defined in `common/collector_config.hpp`. CPU, memory,
and disk thresholds are absolute percentages. Network thresholds are combined
receive plus transmit megabits per second per interface. Process watches use
executable names (see "Disk And Process Collector Semantics") and expected instance counts; `ProcessCollector` always
includes matching watched processes in `metrics.top_processes`, even when they
are outside the normal top-N sample.

## Disk And Process Collector Semantics

**Disks.** `free_bytes` is the space available to unprivileged writers (as
`df` reports it) and `usage_percent = used / (used + available)`.
Reported mounts exclude pseudo filesystems (proc, sysfs, tmpfs, devtmpfs,
overlay, ...), `squashfs` (snap packages are always 100% used), loop
devices, and repeat mounts of a device already reported (bind mounts, btrfs
subvolumes; the first mount in the mount table wins). Loop filtering and
de-duplication use the device after resolving symlinks (so
`/dev/disk/by-id/...` aliases are handled); `device` in the metric stays the
string from the mount table.

- Linux reads `/proc/self/mounts` and decodes octal escapes (`\040` is a
  space). I/O rates come from `/proc/diskstats`; the mount's device is
  resolved through symlinks, and `/dev/mapper/<name>` aliases are mapped to
  their `dm-N` node through `/sys/block/dm-N/dm/name`.
- Windows reports fixed drives, capacity only (no I/O rates).
- BSD enumerates mounts with `getmntinfo` (`statfs`; `statvfs` on NetBSD),
  filtered as above, and reports no I/O rates.

**Processes.** `cpu_percent` means percent of **one core** on every
platform: 100 is one core fully busy and a process using two cores reports
about 200. It is not clamped to 100 and not divided by the core count. A
process seen for the first time reports 0 until the next sample.

A watch matches a process when its name equals the process's short name or
its executable basename. On Linux the short name (`/proc/<pid>/comm`) is cut
to 15 characters, so for names that long the executable basename from
`/proc/<pid>/exe` is used, falling back to `argv[0]` of `/proc/<pid>/cmdline`
when the link is unreadable. Windows compares names case-insensitively.
FreeBSD `ki_comm` is cut to 19 characters and has no fallback. A matched
process is reported under the watch's configured name. `metrics.watched_processes`
names the watches a snapshot looked for: only for those does a process missing
from `metrics.top_processes` mean that it was not running. Process readers on
FreeBSD, OpenBSD and NetBSD use `sysctl(KERN_PROC)`; OpenBSD does not report
thread counts (always 1); DragonFly BSD reports no processes.

On Windows each process is opened with `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`,
the rights `GetProcessMemoryInfo` documents. When that is denied (protected
processes such as `System`, and other users' processes) it is reopened with
`PROCESS_QUERY_LIMITED_INFORMATION` only: the process is still listed with its
name and CPU, and `memory_rss_bytes` and `memory_vms_bytes` are 0.

## Login Collector Semantics

`metrics.logins` holds `available` and `sessions`, one `{username, terminal,
remote_host, login_time_ms}` per login session. `available` is false when the
agent cannot tell who is logged in; the server then shows a grey light, and
never takes it for "no one is logged in". An agent that predates the field is
treated the same way.

Only people count. Login and lock screens, background sessions (cron) and
sessions that are closing are left out. A locked session, or a disconnected
Remote Desktop session, is still logged in and is reported.

| Platform | Source |
| --- | --- |
| Linux, Rust agent | systemd-logind through libsystemd; `utmp` when logind cannot be asked |
| Linux, FreeBSD, NetBSD and DragonFly, C++ agent | `utmpx` |
| OpenBSD | `utmp` |
| Windows | Remote Desktop Services API (`WTSEnumerateSessions`), which includes the console |

The server counts users, not sessions: one person with three terminals is one
user. Metrics are samples, so a login that starts and ends between two
collections is not seen.

## Adding A Collector

1. Add the metric struct to `common/metrics.hpp` with `to_cbor` / `from_cbor`
   specialisations (the CBOR wire format), and add the field to
   `SystemMetrics`.
2. Add the JSON mapping for the struct and the new `SystemMetrics` field to
   `server-rs/src/json.rs` (the REST API form, a `ToJson` implementation).
3. Add collector source/header files under `agent/collectors/`.
4. Add the files to `agent/collectors/meson.build`.
5. Register the collector in `Agent::Agent()` in `agent/agent.cpp`.
6. Add or update `agent_tests/collector_contract_test.cpp`.
7. Do steps 1, 3, 5 and 6 for the Rust agent as well: the struct and its
   `Wire` codec in `common-rs/thewatcher/src/metrics.rs`, the collector in
   `common-rs/thewatcher/src/collectors/`, its registration in
   `agent-rs/src/collector_set.rs`, and tests in
   `common-rs/thewatcher/tests/`.
8. Update `server-rs/tests/integration_server_agent.rs` if the metric must
   be proven through the server API.
9. Update `dashboard/src/models.ts`, `dashboard/src/status.ts`, and
   the matching file under `dashboard/src/pages/` or `dashboard/src/components/` if the metric is displayed.
10. Update docs and changelog.

More end-to-end extension guidance is in [Development](development.md).

## Verification

Run collector and integration tests:

```powershell
meson test -C builddir-release collector_contract --print-errorlogs
cargo test --workspace --locked
```

If dashboard status mapping changes:

```powershell
cd dashboard
npm.cmd run build
npm.cmd test
```
