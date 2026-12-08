//! CPU usage, per-core usage, core count and load averages (port of
//! `agent/collectors/cpu_collector.*`).
//!
//! Like the C++ collector this fills `usage_percent`, `per_core_usage`,
//! `num_logical_cores` and (Linux only) the load averages. The user / system /
//! idle / iowait split, frequency and physical core count are never collected
//! by either agent and stay 0.

use std::time::{Duration, Instant};

use super::Collector;
use crate::metrics::SystemMetrics;

/// Two samples closer together than this give a delta of a few ticks, which is mostly noise.
pub const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

/// Busy percentage (0-100) between two idle/total tick counter readings.
/// Returns 0 when the counters did not advance or went backwards (wrap, reset).
pub fn cpu_percent_from_delta(previous_idle: u64, previous_total: u64, current_idle: u64, current_total: u64) -> f64 {
    if current_total <= previous_total || current_idle < previous_idle {
        return 0.0;
    }
    let total_delta = (current_total - previous_total) as f64;
    let idle_delta = (current_idle - previous_idle) as f64;
    (100.0 * (total_delta - idle_delta) / total_delta).clamp(0.0, 100.0)
}

/// Raw tick counters at one instant.
#[derive(Debug, Clone)]
pub struct TickSample {
    pub idle: u64,
    /// 0 means the counters were unavailable.
    pub total: u64,
    pub core_idle: Vec<u64>,
    pub core_total: Vec<u64>,
    pub sampled_at: Instant,
}

impl TickSample {
    fn unavailable(sampled_at: Instant) -> Self {
        Self {
            idle: 0,
            total: 0,
            core_idle: Vec::new(),
            core_total: Vec::new(),
            sampled_at,
        }
    }
}

/// Parses `/proc/stat` text: the aggregate `cpu` row and the `cpuN` rows that follow it.
/// Idle is `idle + iowait`; total is the sum of the eight tick fields (user, nice, system,
/// idle, iowait, irq, softirq, steal). Fields an older kernel lacks count as 0.
pub fn parse_proc_stat(text: &str, sampled_at: Instant) -> TickSample {
    let mut sample = TickSample::unavailable(sampled_at);
    for line in text.lines() {
        if !line.starts_with("cpu") {
            break;
        }
        let mut fields = line.split_whitespace();
        let label = fields.next().unwrap_or_default();
        let mut ticks = [0u64; 8];
        for (slot, field) in ticks
            .iter_mut()
            .zip(fields.map_while(|field| field.parse::<u64>().ok()))
        {
            *slot = field;
        }
        let idle = ticks[3].saturating_add(ticks[4]);
        let total = ticks.iter().fold(0u64, |sum, &tick| sum.saturating_add(tick));
        if label == "cpu" {
            sample.idle = idle;
            sample.total = total;
        } else {
            sample.core_idle.push(idle);
            sample.core_total.push(total);
        }
    }
    sample
}

/// The three load averages of `/proc/loadavg` text, or `None` when it is not in that form.
pub fn parse_loadavg(text: &str) -> Option<[f64; 3]> {
    let mut fields = text.split_whitespace();
    let mut next = || fields.next()?.parse::<f64>().ok();
    Some([next()?, next()?, next()?])
}

/// Turns a stream of tick samples into usage figures.
///
/// The first sample is the baseline. Later samples are measured against it, but
/// only once they are at least [`MIN_SAMPLE_INTERVAL`] later; closer samples
/// report the previous result again.
#[derive(Debug, Default)]
pub struct UsageTracker {
    previous: Option<TickSample>,
    have_result: bool,
    last_usage: f64,
    last_per_core: Vec<f64>,
}

impl UsageTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// True once a baseline sample has been accepted.
    pub fn is_primed(&self) -> bool {
        self.previous.is_some()
    }

    /// How long to wait before taking the sample for the first real value, so the
    /// baseline is old enough for a meaningful delta. Zero once a result exists.
    pub fn settle_delay(&self, now: Instant) -> Duration {
        match (&self.previous, self.have_result) {
            (Some(previous), false) => {
                MIN_SAMPLE_INTERVAL.saturating_sub(now.saturating_duration_since(previous.sampled_at))
            }
            _ => Duration::ZERO,
        }
    }

    /// Takes a sample. Returns false (and changes nothing) when its counters are unavailable.
    pub fn observe(&mut self, sample: TickSample) -> bool {
        if sample.total == 0 {
            return false;
        }
        let Some(previous) = &self.previous else {
            self.previous = Some(sample);
            return true;
        };
        if sample.sampled_at.saturating_duration_since(previous.sampled_at) >= MIN_SAMPLE_INTERVAL {
            self.last_usage = cpu_percent_from_delta(previous.idle, previous.total, sample.idle, sample.total);
            // Only cores present in both samples are comparable.
            let cores = previous.core_total.len().min(sample.core_total.len());
            self.last_per_core = (0..cores)
                .map(|core| {
                    cpu_percent_from_delta(
                        previous.core_idle[core],
                        previous.core_total[core],
                        sample.core_idle[core],
                        sample.core_total[core],
                    )
                })
                .collect();
            self.have_result = true;
            self.previous = Some(sample);
        }
        // Otherwise the previous result is reported again: a delta of a few ticks would be noise.
        true
    }

    pub fn usage_percent(&self) -> f64 {
        self.last_usage
    }

    pub fn per_core_usage(&self) -> &[f64] {
        &self.last_per_core
    }
}

#[derive(Debug)]
pub struct CpuCollector {
    tracker: UsageTracker,
}

impl CpuCollector {
    /// Takes the baseline tick sample so the first `update` reports a real value.
    pub fn new() -> Self {
        let mut tracker = UsageTracker::new();
        tracker.observe(read_sample());
        Self { tracker }
    }
}

impl Default for CpuCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for CpuCollector {
    fn name(&self) -> &'static str {
        "cpu"
    }

    fn update(&mut self, metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        let cpu = &mut metrics.cpu;
        cpu.num_logical_cores = logical_core_count();

        if !self.tracker.is_primed() {
            // The constructor could not read the counters; try again now.
            self.tracker.observe(read_sample());
            if !self.tracker.is_primed() {
                log::debug!("CPU collector could not read a valid CPU sample");
                return Ok(());
            }
        }

        std::thread::sleep(self.tracker.settle_delay(Instant::now()));
        if !self.tracker.observe(read_sample()) {
            log::debug!("CPU collector could not read a valid CPU sample");
            return Ok(());
        }

        cpu.usage_percent = self.tracker.usage_percent();
        cpu.per_core_usage = self.tracker.per_core_usage().to_vec();
        read_load_average(cpu);
        log::trace!(
            "CPU collector updated usage={:.2} cores={} per_core_samples={}",
            cpu.usage_percent,
            cpu.num_logical_cores,
            cpu.per_core_usage.len()
        );
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn read_sample() -> TickSample {
    let sampled_at = Instant::now();
    match std::fs::read("/proc/stat") {
        Ok(bytes) => parse_proc_stat(&String::from_utf8_lossy(&bytes), sampled_at),
        Err(_) => TickSample::unavailable(sampled_at),
    }
}

#[cfg(target_os = "linux")]
fn read_load_average(cpu: &mut crate::metrics::CpuMetrics) {
    let Ok(bytes) = std::fs::read("/proc/loadavg") else {
        return;
    };
    if let Some([one, five, fifteen]) = parse_loadavg(&String::from_utf8_lossy(&bytes)) {
        cpu.load_avg_1m = one;
        cpu.load_avg_5m = five;
        cpu.load_avg_15m = fifteen;
    }
}

/// Online logical CPUs, as `std::thread::hardware_concurrency` counts them in the C++ agent
/// (unlike `available_parallelism` this ignores affinity and cgroup limits, so it matches the
/// number of rows in `/proc/stat`).
#[cfg(target_os = "linux")]
fn logical_core_count() -> i32 {
    // SAFETY: sysconf takes an integer name and has no memory preconditions.
    let online = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    i32::try_from(online).unwrap_or(0)
}

#[cfg(windows)]
fn read_sample() -> TickSample {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetSystemTimes;

    fn filetime_to_u64(time: &FILETIME) -> u64 {
        (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
    }

    let sampled_at = Instant::now();
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut idle, mut kernel, mut user) = (zero, zero, zero);
    // SAFETY: the three pointers are valid, writable FILETIMEs for the duration of the call.
    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
        return TickSample::unavailable(sampled_at);
    }
    // Kernel time already includes idle time. Per-core counters are not collected on Windows
    // (the C++ agent does not either), so the per-core vectors stay empty.
    TickSample {
        idle: filetime_to_u64(&idle),
        total: filetime_to_u64(&kernel).saturating_add(filetime_to_u64(&user)),
        core_idle: Vec::new(),
        core_total: Vec::new(),
        sampled_at,
    }
}

/// Windows has no load average; the C++ agent leaves the fields at 0 as well.
#[cfg(windows)]
fn read_load_average(_cpu: &mut crate::metrics::CpuMetrics) {}

#[cfg(windows)]
fn logical_core_count() -> i32 {
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    // SAFETY: SYSTEM_INFO is plain data for which all-zero bytes are a valid value.
    let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid, writable SYSTEM_INFO.
    unsafe { GetSystemInfo(&mut info) };
    i32::try_from(info.dwNumberOfProcessors).unwrap_or(0)
}
