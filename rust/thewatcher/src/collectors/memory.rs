//! Memory and swap usage (port of `agent/collectors/memory_collector.*`).

use super::Collector;
use crate::metrics::{MemoryMetrics, SystemMetrics};

/// Swap figures. Always `used + free == total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SwapUsage {
    pub total: u64,
    pub used: u64,
    pub free: u64,
}

/// Swap figures from the total and the amount in use. No swap (total == 0) gives
/// 0/0/0 whatever `used` is.
pub fn swap_usage_from_used(total: u64, used: u64) -> SwapUsage {
    let used = used.min(total);
    SwapUsage {
        total,
        used,
        free: total - used,
    }
}

/// Swap figures from the total and the amount still free.
pub fn swap_usage_from_free(total: u64, free: u64) -> SwapUsage {
    let free = free.min(total);
    SwapUsage {
        total,
        used: total - free,
        free,
    }
}

/// Percentage (0-100) of memory in use, given what is available. 0 when total is 0.
pub fn memory_usage_percent(total: u64, available: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    100.0 * total.saturating_sub(available) as f64 / total as f64
}

/// The `/proc/meminfo` fields the collector uses, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Meminfo {
    pub mem_total: u64,
    pub mem_free: u64,
    pub mem_available: u64,
    pub buffers: u64,
    pub cached: u64,
    pub sreclaimable: u64,
    pub swap_total: u64,
    pub swap_free: u64,
}

/// Parses `/proc/meminfo` text (`Key:   value kB`). Unknown keys and lines that are not
/// `key: number` are ignored; absent fields stay 0.
pub fn parse_meminfo(text: &str) -> Meminfo {
    let mut info = Meminfo::default();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(key), Some(value)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(kibibytes) = value.parse::<u64>() else {
            continue;
        };
        let bytes = kibibytes.saturating_mul(1024);
        match key {
            "MemTotal:" => info.mem_total = bytes,
            "MemFree:" => info.mem_free = bytes,
            "MemAvailable:" => info.mem_available = bytes,
            "Buffers:" => info.buffers = bytes,
            "Cached:" => info.cached = bytes,
            "SReclaimable:" => info.sreclaimable = bytes,
            "SwapTotal:" => info.swap_total = bytes,
            "SwapFree:" => info.swap_free = bytes,
            _ => {}
        }
    }
    info
}

fn apply_swap(memory: &mut MemoryMetrics, swap: SwapUsage) {
    memory.swap_total_bytes = swap.total;
    memory.swap_used_bytes = swap.used;
    memory.swap_free_bytes = swap.free;
}

/// Fills `memory` from Linux meminfo figures.
pub fn apply_meminfo(memory: &mut MemoryMetrics, info: &Meminfo) {
    memory.total_bytes = info.mem_total;
    memory.free_bytes = info.mem_free;
    memory.available_bytes = info.mem_available;
    memory.buffers_bytes = info.buffers;
    memory.cached_bytes = info.cached.saturating_add(info.sreclaimable);
    // Containers and odd kernels can report a cache larger than the remainder: never wrap.
    memory.used_bytes = info
        .mem_total
        .saturating_sub(info.mem_free)
        .saturating_sub(info.buffers)
        .saturating_sub(info.cached)
        .saturating_sub(info.sreclaimable);
    memory.usage_percent = memory_usage_percent(info.mem_total, info.mem_available);
    apply_swap(memory, swap_usage_from_free(info.swap_total, info.swap_free));
}

/// Fills the physical memory figures from Windows `GlobalMemoryStatusEx` values.
/// `load_percent` is `dwMemoryLoad`, already 0-100. Windows has no buffer/cache split here.
pub fn apply_physical_memory(memory: &mut MemoryMetrics, total: u64, available: u64, load_percent: u32) {
    memory.total_bytes = total;
    memory.free_bytes = available;
    memory.available_bytes = available;
    memory.used_bytes = total.saturating_sub(available);
    memory.usage_percent = f64::from(load_percent);
}

#[derive(Debug, Default)]
pub struct MemoryCollector {}

impl MemoryCollector {
    pub fn new() -> Self {
        Self {}
    }
}

impl Collector for MemoryCollector {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn update(&mut self, metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        if !read_memory(&mut metrics.memory) {
            return Ok(());
        }
        let memory = &metrics.memory;
        log::trace!(
            "Memory collector updated total={} used={} available={} usage={:.2}",
            memory.total_bytes,
            memory.used_bytes,
            memory.available_bytes,
            memory.usage_percent
        );
        Ok(())
    }
}

/// Fills `memory` from the OS. Returns false (leaving it untouched) when the OS gave nothing.
#[cfg(target_os = "linux")]
fn read_memory(memory: &mut MemoryMetrics) -> bool {
    let Ok(bytes) = std::fs::read("/proc/meminfo") else {
        log::debug!("Memory collector could not open /proc/meminfo");
        return false;
    };
    apply_meminfo(memory, &parse_meminfo(&String::from_utf8_lossy(&bytes)));
    true
}

#[cfg(windows)]
fn read_memory(memory: &mut MemoryMetrics) -> bool {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    // SAFETY: MEMORYSTATUSEX is plain data for which all-zero bytes are a valid value.
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: `status` is a valid MEMORYSTATUSEX with `dwLength` set.
    if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 {
        log::debug!("Memory collector GlobalMemoryStatusEx failed");
        return false;
    }
    apply_physical_memory(memory, status.ullTotalPhys, status.ullAvailPhys, status.dwMemoryLoad);
    apply_swap(memory, read_page_file_usage());
    true
}

/// Real page file size and use, summed over every page file. `ullTotalPageFile` and
/// `ullAvailPageFile` are the commit limit and the commit headroom, not the page file,
/// so they cannot be used for swap.
#[cfg(windows)]
fn read_page_file_usage() -> SwapUsage {
    use std::ffi::c_void;

    use windows_sys::Win32::System::ProcessStatus::{ENUM_PAGE_FILE_INFORMATION, EnumPageFilesW};
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    #[derive(Default)]
    struct PageFileTotals {
        total_pages: u64,
        in_use_pages: u64,
    }

    // EnumPageFilesW callback: sums every page file. Sizes are in pages.
    unsafe extern "system" fn add_page_file(
        context: *mut c_void,
        info: *mut ENUM_PAGE_FILE_INFORMATION,
        _filename: windows_sys::core::PCWSTR,
    ) -> windows_sys::core::BOOL {
        // SAFETY: `context` is the `PageFileTotals` passed to EnumPageFilesW below and `info`
        // points to a valid record for the duration of this callback.
        let (totals, info) = unsafe { (&mut *context.cast::<PageFileTotals>(), &*info) };
        totals.total_pages += info.TotalSize as u64;
        totals.in_use_pages += info.TotalInUse as u64;
        1
    }

    let mut totals = PageFileTotals::default();
    // SAFETY: the callback matches the required signature and `totals` outlives the call.
    if unsafe { EnumPageFilesW(Some(add_page_file), std::ptr::from_mut(&mut totals).cast()) } == 0 {
        return SwapUsage::default();
    }
    // SAFETY: SYSTEM_INFO is plain data for which all-zero bytes are a valid value.
    let mut system: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `system` is a valid, writable SYSTEM_INFO.
    unsafe { GetSystemInfo(&mut system) };
    let page_size = u64::from(system.dwPageSize);
    swap_usage_from_used(
        totals.total_pages.saturating_mul(page_size),
        totals.in_use_pages.saturating_mul(page_size),
    )
}
