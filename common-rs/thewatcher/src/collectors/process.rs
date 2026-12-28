//! Top-N processes by CPU, plus watched processes (port of
//! `agent/collectors/process_collector.*`).
//!
//! CPU percent needs two samples of a process's CPU time, so every process
//! reports 0 on the first update (and on the first update after it appears).
//! A process is told apart from a later one that reuses its pid by its start
//! time, so the new one also starts at 0.
//! It is percent of ONE core on every OS: 100 is one core fully busy and 200
//! is two, so it may exceed 100 on multi-core hosts.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use super::Collector;
use crate::collector_config::ProcessWatchConfig;
use crate::metrics::{ProcessInfo, SystemMetrics};

/// Per-process record shared by every platform's reader.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProcRecord {
    pub pid: u32,
    /// Short name: comm on Linux, image name on Windows.
    pub name: String,
    /// Executable basename when it can differ from `name` (Linux comm is cut to 15 characters).
    pub exe_name: String,
    pub status: String,
    /// User + system time in the platform's tick unit.
    pub cpu_ticks: u64,
    /// When the process started, in a platform unit: clock ticks after boot
    /// on Linux, a FILETIME on Windows; 0 when it cannot be read. With the pid
    /// it tells this process apart from a later one that reuses the pid.
    pub start_time: u64,
    pub cpu_percent: f64,
    pub rss_bytes: u64,
    pub vms_bytes: u64,
    pub username: String,
    pub num_threads: i32,
}

// ── Platform independent helpers (tested on every platform) ──────────────────

/// Basename of an executable path (either separator). A " (deleted)" suffix
/// that Linux appends to `/proc/<pid>/exe` is removed.
pub fn executable_basename(path: &str) -> String {
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    path.rsplit(['/', '\\']).next().unwrap_or_default().to_string()
}

/// Basename of the first argument of a NUL separated `/proc/<pid>/cmdline`.
pub fn argv0_basename(cmdline: &[u8]) -> String {
    let argv0 = cmdline.split(|&b| b == 0).next().unwrap_or_default();
    executable_basename(&String::from_utf8_lossy(argv0))
}

/// True when a watch names this process: it equals the short name or the
/// executable basename. Windows image names are matched case-insensitively.
pub fn process_matches_watch(watch_name: &str, name: &str, exe_name: &str, case_insensitive: bool) -> bool {
    let equal = |a: &str, b: &str| {
        if case_insensitive {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    !watch_name.is_empty() && (equal(watch_name, name) || (!exe_name.is_empty() && equal(watch_name, exe_name)))
}

/// Percent of one core used over `elapsed_seconds`. `ticks_per_second` is the
/// platform's tick unit (clock ticks, or 100-ns units on Windows).
pub fn cpu_percent_of_one_core(delta_ticks: u64, elapsed_seconds: f64, ticks_per_second: f64) -> f64 {
    if elapsed_seconds <= 0.0 || ticks_per_second <= 0.0 {
        return 0.0;
    }
    100.0 * delta_ticks as f64 / (elapsed_seconds * ticks_per_second)
}

/// A process's CPU time at one update, kept per pid for the next update.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CpuSample {
    /// `ProcRecord::start_time`: which process held the pid.
    pub start_time: u64,
    pub cpu_ticks: u64,
    pub taken_at: Instant,
}

/// Percent of one core used between `previous`, the last sample of the same
/// pid, and `current`. 0 when there is no previous sample, when it belongs to
/// an earlier process that held the pid (a different start time), or when the
/// CPU time went backwards.
pub fn cpu_percent_since(previous: Option<&CpuSample>, current: &CpuSample, ticks_per_second: f64) -> f64 {
    match previous {
        Some(previous) if previous.start_time == current.start_time && current.cpu_ticks >= previous.cpu_ticks => {
            let elapsed = current.taken_at.duration_since(previous.taken_at).as_secs_f64();
            cpu_percent_of_one_core(current.cpu_ticks - previous.cpu_ticks, elapsed, ticks_per_second)
        }
        _ => 0.0,
    }
}

/// Windows: after `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION |
/// PROCESS_VM_READ` (the rights `GetProcessMemoryInfo` documents) fails with
/// this error code, true means retry with `PROCESS_QUERY_LIMITED_INFORMATION`
/// only, so the process is still listed with its name and CPU but with memory
/// reported as 0.
pub fn open_process_should_retry_limited(last_error: u32) -> bool {
    const ERROR_ACCESS_DENIED: u32 = 5;
    last_error == ERROR_ACCESS_DENIED
}

fn active_watches(watches: &[ProcessWatchConfig]) -> impl Iterator<Item = &ProcessWatchConfig> {
    watches.iter().filter(|watch| watch.enabled && !watch.name.is_empty())
}

/// The names of the active watches when any process was listed at all. None
/// means the list could not be read, so nothing was looked for.
pub fn watches_looked_for(discovered: usize, watches: &[ProcessWatchConfig]) -> Vec<String> {
    if discovered == 0 {
        return Vec::new();
    }
    active_watches(watches).map(|watch| watch.name.clone()).collect()
}

/// Top `limit` processes by `cpu_percent`, plus every process matching an
/// enabled watch. A process matching a watch is reported under the watch's
/// name so the dashboard's exact-name count sees it.
pub fn select_reported_processes(
    mut all: Vec<ProcRecord>,
    limit: i32,
    watches: &[ProcessWatchConfig],
    case_insensitive: bool,
) -> Vec<ProcRecord> {
    // Watched processes are reported under the watch's name (first watch wins).
    let mut watched_pids = HashSet::new();
    for watch in active_watches(watches) {
        for proc in &mut all {
            if watched_pids.contains(&proc.pid)
                || !process_matches_watch(&watch.name, &proc.name, &proc.exe_name, case_insensitive)
            {
                continue;
            }
            proc.name.clone_from(&watch.name);
            watched_pids.insert(proc.pid);
        }
    }

    // A stable sort keeps the discovery order between equally busy processes.
    all.sort_by(|a, b| b.cpu_percent.total_cmp(&a.cpu_percent));

    let top_count = usize::try_from(limit.max(0)).unwrap_or_default();
    all.into_iter()
        .enumerate()
        .filter(|(index, proc)| *index < top_count || watched_pids.contains(&proc.pid))
        .map(|(_, proc)| proc)
        .collect()
}

// ── Linux /proc parsers (plain text, compiled everywhere so they are tested everywhere) ──

/// The fields of `/proc/<pid>/stat` the collector reports.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcStat {
    pub name: String,
    pub state: char,
    /// utime + stime, in clock ticks.
    pub cpu_ticks: u64,
    pub num_threads: i32,
    /// starttime: when the process started, in clock ticks after boot.
    pub start_ticks: u64,
    pub vsize_bytes: u64,
    pub rss_pages: u64,
}

/// Parses one `/proc/<pid>/stat` line. `None` when it is truncated or malformed.
pub fn parse_proc_stat(line: &str) -> Option<ProcStat> {
    // comm is enclosed in parentheses and may itself contain spaces and parentheses.
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    if close < open {
        return None;
    }
    let fields: Vec<&str> = line[close + 1..].split_whitespace().collect();
    // After comm: state(0) ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt
    // utime(11) stime(12) cutime cstime priority nice num_threads(17) itrealvalue starttime(19)
    // vsize(20) rss(21)
    if fields.len() < 22 {
        return None;
    }
    let number = |index: usize| fields[index].parse::<u64>().ok();
    Some(ProcStat {
        name: line[open + 1..close].to_string(),
        state: fields[0].chars().next()?,
        cpu_ticks: number(11)?.saturating_add(number(12)?),
        num_threads: i32::try_from(fields[17].parse::<i64>().ok()?).unwrap_or(i32::MAX),
        start_ticks: number(19)?,
        vsize_bytes: number(20)?,
        // The kernel reports rss as signed; a transient negative value counts as 0.
        rss_pages: u64::try_from(fields[21].parse::<i64>().ok()?).unwrap_or(0),
    })
}

/// The real uid from the `Uid:` line of `/proc/<pid>/status`.
pub fn parse_status_uid(status: &str) -> Option<u32> {
    let rest = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    rest.split_whitespace().next()?.parse().ok()
}

// ── Collector ────────────────────────────────────────────────────────────────

/// Top-N process collector with always-reported watched processes.
#[derive(Debug)]
pub struct ProcessCollector {
    limit: i32,
    watches: Vec<ProcessWatchConfig>,
    /// The last CPU sample per pid, for the next CPU percent.
    previous: HashMap<u32, CpuSample>,
}

impl ProcessCollector {
    /// `limit` is the top-N count (1..=1000, `limits::PROCESS_LIMIT_RANGE`).
    /// The caller validates it; like the C++ collector a limit of zero or
    /// less reports only watched processes.
    pub fn new(limit: i32) -> Self {
        Self {
            limit,
            watches: Vec::new(),
            previous: HashMap::new(),
        }
    }

    pub fn set_limit(&mut self, limit: i32) {
        self.limit = limit;
    }

    /// Replaces the server-pushed watched processes.
    pub fn set_watches(&mut self, watches: Vec<ProcessWatchConfig>) {
        self.watches = watches;
    }
}

impl Collector for ProcessCollector {
    fn name(&self) -> &'static str {
        "process"
    }

    fn update(&mut self, metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        let now = Instant::now();
        let mut procs = match platform::read_all() {
            Ok(procs) => procs,
            Err(error) => {
                // Stale processes would be worse than none.
                metrics.top_processes.clear();
                metrics.watched_processes.clear();
                return Err(error);
            }
        };
        let discovered = procs.len();

        // CPU percent uses the previous sample of the same pid, if the same
        // process still holds it.
        let mut alive = HashSet::with_capacity(procs.len());
        for proc in &mut procs {
            alive.insert(proc.pid);
            let sample = CpuSample {
                start_time: proc.start_time,
                cpu_ticks: proc.cpu_ticks,
                taken_at: now,
            };
            proc.cpu_percent = cpu_percent_since(self.previous.get(&proc.pid), &sample, platform::ticks_per_second());
            self.previous.insert(proc.pid, sample);
        }
        // Prune processes that have exited.
        self.previous.retain(|pid, _| alive.contains(pid));

        let reported = select_reported_processes(procs, self.limit, &self.watches, platform::CASE_INSENSITIVE_NAMES);
        metrics.top_processes = reported
            .into_iter()
            .map(|p| ProcessInfo {
                pid: p.pid,
                name: p.name,
                status: p.status,
                cpu_percent: p.cpu_percent,
                memory_rss_bytes: p.rss_bytes,
                memory_vms_bytes: p.vms_bytes,
                username: p.username,
                num_threads: p.num_threads,
            })
            .collect();
        metrics.watched_processes = watches_looked_for(discovered, &self.watches);

        log::trace!(
            "Process collector updated discovered={discovered} reported={} limit={} watches={}",
            metrics.top_processes.len(),
            self.limit,
            self.watches.len()
        );
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(super) use platform::uid_to_name;

// ── Linux ────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::HashMap;
    use std::ffi::CStr;
    use std::fs;
    use std::io::Read;
    use std::mem::MaybeUninit;

    use anyhow::Context;

    use super::{ProcRecord, argv0_basename, executable_basename, parse_proc_stat, parse_status_uid};

    pub const CASE_INSENSITIVE_NAMES: bool = false;

    /// TASK_COMM_LEN - 1: a comm this long may have been cut.
    const COMM_MAX: usize = 15;

    pub fn ticks_per_second() -> f64 {
        // SAFETY: sysconf takes an integer name and has no memory preconditions.
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if ticks > 0 { ticks as f64 } else { 100.0 }
    }

    fn page_size() -> u64 {
        // SAFETY: sysconf takes an integer name and has no memory preconditions.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        u64::try_from(size).ok().filter(|&s| s > 0).unwrap_or(4096)
    }

    /// The account name of `uid`, or the number when it has none.
    pub fn uid_to_name(uid: u32) -> String {
        let mut buffer = vec![0 as libc::c_char; 4096];
        let mut entry = MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `entry`, `buffer` and `result` are valid for the call, and `buffer.len()` is its true size.
        let status =
            unsafe { libc::getpwuid_r(uid, entry.as_mut_ptr(), buffer.as_mut_ptr(), buffer.len(), &mut result) };
        if status != 0 || result.is_null() {
            return uid.to_string();
        }
        // SAFETY: on success `result` points at `entry`, whose pw_name points into `buffer`.
        // Both are alive and the name is NUL terminated by getpwuid_r.
        let name = unsafe { CStr::from_ptr((*result).pw_name) };
        name.to_string_lossy().into_owned()
    }

    /// comm is cut to 15 characters, so a long watch name can only match the
    /// executable's own name: `/proc/<pid>/exe`, or argv[0] when the link is
    /// unreadable (other users' processes without privileges).
    fn read_exe_name(pid: u32) -> String {
        if let Ok(target) = fs::read_link(format!("/proc/{pid}/exe")) {
            return executable_basename(&target.to_string_lossy());
        }
        let mut cmdline = Vec::new();
        if let Ok(file) = fs::File::open(format!("/proc/{pid}/cmdline")) {
            // Only argv[0] matters, so 512 bytes are plenty. A read error leaves what was read.
            let _ = file.take(512).read_to_end(&mut cmdline);
        }
        argv0_basename(&cmdline)
    }

    /// One process, or `None` when it exited while being read.
    fn read_process(pid: u32, page_size: u64, users: &mut HashMap<u32, String>) -> Option<ProcRecord> {
        let stat_bytes = fs::read(format!("/proc/{pid}/stat")).ok()?;
        let stat = parse_proc_stat(&String::from_utf8_lossy(&stat_bytes))?;
        let mut record = ProcRecord {
            pid,
            exe_name: if stat.name.len() >= COMM_MAX {
                read_exe_name(pid)
            } else {
                String::new()
            },
            name: stat.name,
            status: stat.state.to_string(),
            cpu_ticks: stat.cpu_ticks,
            start_time: stat.start_ticks,
            rss_bytes: stat.rss_pages.saturating_mul(page_size),
            vms_bytes: stat.vsize_bytes,
            num_threads: stat.num_threads,
            ..ProcRecord::default()
        };
        let uid = fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|text| parse_status_uid(&text));
        if let Some(uid) = uid {
            record.username = users.entry(uid).or_insert_with(|| uid_to_name(uid)).clone();
        }
        Some(record)
    }

    pub fn read_all() -> anyhow::Result<Vec<ProcRecord>> {
        let page_size = page_size();
        let mut users = HashMap::new();
        let mut out = Vec::new();
        for entry in fs::read_dir("/proc").context("cannot read /proc")?.flatten() {
            let file_name = entry.file_name();
            let Some(pid) = file_name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
                continue; // not a process directory
            };
            out.extend(read_process(pid, page_size, &mut users));
        }
        Ok(out)
    }
}

// ── Windows ──────────────────────────────────────────────────────────────────

#[cfg(windows)]
mod platform {
    use std::io;
    use std::mem::size_of;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };

    use super::{ProcRecord, open_process_should_retry_limited};

    /// Windows image names are case-insensitive.
    pub const CASE_INSENSITIVE_NAMES: bool = true;

    pub fn ticks_per_second() -> f64 {
        10_000_000.0 // FILETIME: 100-ns intervals
    }

    /// Takes ownership of a kernel handle. Null and INVALID_HANDLE_VALUE both mean "no handle".
    fn own(handle: HANDLE) -> Option<OwnedHandle> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: the handle is neither null nor invalid and the caller got it from a call that
        // transfers ownership; OwnedHandle closes it exactly once.
        Some(unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    /// Opens a process for reading. `GetProcessMemoryInfo` documents
    /// PROCESS_QUERY_[LIMITED_]INFORMATION plus PROCESS_VM_READ. Protected and
    /// other users' processes refuse VM_READ, so they are reopened with limited
    /// access only: they stay listed with name and CPU, and their memory is
    /// reported as 0. The flag says whether memory can be read.
    fn open_process(pid: u32) -> Option<(OwnedHandle, bool)> {
        const LIMITED: u32 = PROCESS_QUERY_LIMITED_INFORMATION;
        // SAFETY: OpenProcess takes plain values and returns a new handle or null.
        let full = own(unsafe { OpenProcess(LIMITED | PROCESS_VM_READ, 0, pid) });
        if let Some(handle) = full {
            return Some((handle, true));
        }
        // Read the error before any other call can overwrite it.
        let error = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if open_process_should_retry_limited(u32::try_from(error).unwrap_or(0)) {
            // SAFETY: as above.
            return own(unsafe { OpenProcess(LIMITED, 0, pid) }).map(|handle| (handle, false));
        }
        None
    }

    fn filetime_to_u64(time: FILETIME) -> u64 {
        (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
    }

    /// (creation time, user + kernel time), both in 100-ns units.
    fn times(process: &OwnedHandle) -> Option<(u64, u64)> {
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        // SAFETY: the handle is open and the four out-pointers refer to live FILETIMEs.
        let ok = unsafe {
            GetProcessTimes(
                process.as_raw_handle(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        };
        (ok != 0).then(|| {
            (
                filetime_to_u64(created),
                filetime_to_u64(kernel) + filetime_to_u64(user),
            )
        })
    }

    /// (working set, private usage) in bytes.
    fn memory(process: &OwnedHandle) -> Option<(u64, u64)> {
        // SAFETY: PROCESS_MEMORY_COUNTERS_EX is plain integers; all-zero is a valid value.
        let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        // SAFETY: the handle is open with PROCESS_VM_READ, and `counters` is a live struct whose
        // size is passed as `cb`. The _EX struct begins with the PROCESS_MEMORY_COUNTERS layout.
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                process.as_raw_handle(),
                (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
                counters.cb,
            )
        };
        (ok != 0).then_some((counters.WorkingSetSize as u64, counters.PrivateUsage as u64))
    }

    fn read_process(entry: &PROCESSENTRY32W) -> ProcRecord {
        let name_len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let mut record = ProcRecord {
            pid: entry.th32ProcessID,
            name: String::from_utf16_lossy(&entry.szExeFile[..name_len]),
            status: "running".to_string(),
            num_threads: i32::try_from(entry.cntThreads).unwrap_or(i32::MAX),
            ..ProcRecord::default()
        };
        if let Some((process, memory_readable)) = open_process(entry.th32ProcessID) {
            if let Some((created, cpu_ticks)) = times(&process) {
                record.start_time = created;
                record.cpu_ticks = cpu_ticks;
            }
            if memory_readable && let Some((rss, vms)) = memory(&process) {
                record.rss_bytes = rss;
                record.vms_bytes = vms;
            }
        }
        record
    }

    pub fn read_all() -> anyhow::Result<Vec<ProcRecord>> {
        // SAFETY: CreateToolhelp32Snapshot takes plain values and returns a new handle.
        let snapshot = own(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })
            .ok_or_else(|| anyhow::anyhow!("CreateToolhelp32Snapshot failed: {}", io::Error::last_os_error()))?;

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..PROCESSENTRY32W::default()
        };
        let mut out = Vec::new();
        // SAFETY: the snapshot handle is open and `entry` is a live struct with dwSize set.
        let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } != 0;
        while more {
            out.push(read_process(&entry));
            // SAFETY: as above.
            more = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } != 0;
        }
        Ok(out)
    }
}
