//! Mounted volume usage and read/write rates (port of `agent/collectors/disk_collector.*`).
//!
//! Linux reads `/proc/self/mounts` and takes I/O rates from `/proc/diskstats`.
//! Windows reports the fixed drives, capacity only (no I/O rates), as the C++ agent does.

use std::collections::HashMap;
use std::time::Instant;

use super::Collector;
use crate::metrics::{DiskMetrics, SystemMetrics};

/// Sizes of one filesystem, as `std::filesystem::space` reports them in the C++ agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpaceInfo {
    pub capacity: u64,
    /// All free space, including blocks reserved for root.
    pub free: u64,
    /// Free space that unprivileged writers can use.
    pub available: u64,
}

/// Fills a disk's total/free/used bytes and `usage_percent` from `space`, as `df` does
/// (issue #158). `free_bytes` is the space unprivileged writers can still use; `used_bytes`
/// is capacity - free, so blocks reserved for root (5% by default on ext4) count as neither
/// used nor free. `usage_percent = used / (used + available)`, so usage reaches 100% when a
/// normal process gets ENOSPC.
pub fn apply_space_info(disk: &mut DiskMetrics, space: SpaceInfo) {
    // available <= free <= capacity on every platform; clamp in case a filesystem reports
    // inconsistent values.
    let free = space.free.min(space.capacity);
    let available = space.available.min(free);
    disk.total_bytes = space.capacity;
    disk.free_bytes = available;
    disk.used_bytes = space.capacity - free;
    let usable = disk.used_bytes + available;
    disk.usage_percent = if usable > 0 {
        100.0 * disk.used_bytes as f64 / usable as f64
    } else {
        0.0
    };
}

/// One row of a mount table (`/proc/self/mounts`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MountEntry {
    pub device: String,
    pub mount_point: String,
    pub filesystem: String,
    /// Device after resolving symlinks; set by [`filter_mounts`].
    pub canonical_device: String,
}

/// Decodes the octal escapes (`\040` for a space, `\011` tab, `\012` newline, `\134`
/// backslash) the Linux kernel writes into `/proc/self/mounts` fields. Anything that is
/// not a complete three-digit octal escape is left as is (issue #96).
pub fn unescape_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let is_octal = |byte: u8| (b'0'..=b'7').contains(&byte);
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let escaped = bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && bytes[index + 1..=index + 3].iter().all(|&digit| is_octal(digit));
        if escaped {
            // Three octal digits can exceed one byte (\777); the C++ cast truncates, so does `as u8`.
            let value = (u32::from(bytes[index + 1] - b'0') << 6)
                | (u32::from(bytes[index + 2] - b'0') << 3)
                | u32::from(bytes[index + 3] - b'0');
            out.push(value as u8);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    // Escapes can spell multi-byte UTF-8 characters; anything else invalid is replaced.
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `/proc/self/mounts` text. Lines with fewer than three fields are skipped;
/// device and mount point are unescaped.
pub fn parse_mount_table(text: &str) -> Vec<MountEntry> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (device, mount_point, filesystem) = (fields.next()?, fields.next()?, fields.next()?);
            Some(MountEntry {
                device: unescape_mount_field(device),
                mount_point: unescape_mount_field(mount_point),
                filesystem: filesystem.to_owned(),
                canonical_device: String::new(),
            })
        })
        .collect()
}

/// True for filesystems that have no storage worth monitoring: kernel pseudo filesystems,
/// stacked filesystems, and squashfs (snap packages), which is always 100% used.
pub fn is_pseudo_filesystem(filesystem: &str) -> bool {
    const PSEUDO: &[&str] = &[
        "proc",
        "procfs",
        "linprocfs",
        "linsysfs",
        "sysfs",
        "devtmpfs",
        "devpts",
        "devfs",
        "fdescfs",
        "tmpfs",
        "ramfs",
        "mfs",
        "cgroup",
        "cgroup2",
        "pstore",
        "bpf",
        "debugfs",
        "tracefs",
        "securityfs",
        "configfs",
        "fusectl",
        "mqueue",
        "hugetlbfs",
        "autofs",
        "overlay",
        "squashfs",
        "binfmt_misc",
        "nsfs",
        "efivarfs",
        "selinuxfs",
        "rpc_pipefs",
        "nullfs",
        "unionfs",
        "kernfs",
        "ptyfs",
    ];
    PSEUDO.contains(&filesystem)
}

/// Keeps the mounts worth reporting: drops pseudo filesystems and loop devices, and keeps
/// only the first mount of each device so bind mounts and btrfs subvolumes are not reported
/// twice. With `require_block_device` only `/dev/*` devices are kept.
///
/// `resolve` maps a device path to its canonical node (realpath); it is applied once per
/// mount and its result is used for the loop check, the de-duplication and
/// `MountEntry::canonical_device`, while `device` keeps the original string. `None` means
/// the device is already canonical.
pub fn filter_mounts(
    entries: &[MountEntry],
    require_block_device: bool,
    resolve: Option<&dyn Fn(&str) -> String>,
) -> Vec<MountEntry> {
    let mut kept: Vec<MountEntry> = Vec::new();
    for entry in entries {
        if is_pseudo_filesystem(&entry.filesystem) {
            continue;
        }
        if require_block_device && !entry.device.starts_with("/dev/") {
            continue;
        }
        // Resolve once: aliases such as /dev/disk/by-id/... may point at a loop device or
        // at a device already reported.
        let canonical_device = resolve.map_or_else(|| entry.device.clone(), |resolve| resolve(&entry.device));
        if canonical_device.starts_with("/dev/loop") {
            continue;
        }
        // Bind mounts and btrfs subvolumes repeat the device: report it once.
        if kept.iter().any(|seen| seen.canonical_device == canonical_device) {
            continue;
        }
        kept.push(MountEntry {
            canonical_device,
            ..entry.clone()
        });
    }
    kept
}

/// Name under which a mounted device appears in `/proc/diskstats`. `dm_names` maps a
/// device-mapper name (the `/dev/mapper/<name>` alias) to its `dm-N` node, as read from
/// `/sys/block/dm-N/dm/name`; other devices use their basename.
pub fn diskstats_name_for_device(device: &str, dm_names: &HashMap<String, String>) -> String {
    let base = device
        .rfind(['/', '\\'])
        .map_or(device, |position| &device[position + 1..]);
    dm_names.get(base).cloned().unwrap_or_else(|| base.to_owned())
}

/// Cumulative sector counters of one device at one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoSample {
    pub read_sectors: u64,
    pub write_sectors: u64,
    pub sampled_at: Instant,
}

/// Parses `/proc/diskstats` text into per-device sector counters. Rows that are too short
/// or not numeric are skipped.
pub fn parse_diskstats(text: &str, sampled_at: Instant) -> HashMap<String, IoSample> {
    let mut samples = HashMap::new();
    for line in text.lines() {
        // major minor name, then reads completed/merged/sectors/ms and writes completed/merged/sectors.
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        if let (Ok(read_sectors), Ok(write_sectors)) = (fields[5].parse(), fields[9].parse()) {
            samples.insert(
                fields[2].to_owned(),
                IoSample {
                    read_sectors,
                    write_sectors,
                    sampled_at,
                },
            );
        }
    }
    samples
}

/// Bytes per second from two sector counter readings; 0 when no time passed or the counter
/// went backwards. `/proc/diskstats` sectors are always 512 bytes.
pub fn sectors_per_second(previous: u64, current: u64, elapsed_seconds: f64) -> u64 {
    const SECTOR_SIZE: f64 = 512.0;
    if elapsed_seconds <= 0.0 || current < previous {
        return 0;
    }
    ((current - previous) as f64 * SECTOR_SIZE / elapsed_seconds) as u64
}

/// Sets each disk's read/write rates from the change between the previous and current
/// samples. `io_names[i]` is the diskstats name of `disks[i]`. A disk missing from either
/// sample keeps its rates at 0.
pub fn apply_io_rates(
    disks: &mut [DiskMetrics],
    io_names: &[String],
    previous: &HashMap<String, IoSample>,
    current: &HashMap<String, IoSample>,
) {
    for (disk, name) in disks.iter_mut().zip(io_names) {
        let (Some(before), Some(now)) = (previous.get(name), current.get(name)) else {
            continue;
        };
        let elapsed = now
            .sampled_at
            .saturating_duration_since(before.sampled_at)
            .as_secs_f64();
        disk.read_bytes_per_sec = sectors_per_second(before.read_sectors, now.read_sectors, elapsed);
        disk.write_bytes_per_sec = sectors_per_second(before.write_sectors, now.write_sectors, elapsed);
    }
}

#[derive(Debug, Default)]
pub struct DiskCollector {
    /// Previous `/proc/diskstats` readings (Linux). Always empty on Windows.
    previous_io: HashMap<String, IoSample>,
}

impl DiskCollector {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Collector for DiskCollector {
    fn name(&self) -> &'static str {
        "disk"
    }

    fn update(&mut self, metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        let (mut disks, io_names) = read_mounts();

        let current_io = read_io_samples();
        apply_io_rates(&mut disks, &io_names, &self.previous_io, &current_io);
        self.previous_io = current_io;

        log::trace!("Disk collector updated mounts={}", disks.len());
        metrics.disks = disks;
        Ok(())
    }
}

/// Mounted volumes with their sizes, plus the diskstats name of each (parallel to the disks).
#[cfg(target_os = "linux")]
fn read_mounts() -> (Vec<DiskMetrics>, Vec<String>) {
    use std::path::Path;

    let table = std::fs::read("/proc/self/mounts").map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    let entries = parse_mount_table(table.as_deref().unwrap_or_default());

    // dm-N names are what /proc/diskstats uses; /dev/mapper/<name> is an alias.
    let dm_names = read_dm_names(Path::new("/sys/block"));

    // Follow symlinks (/dev/disk/by-uuid/..., /dev/mapper/...) to the real node, once: the
    // result drives loop filtering, de-duplication and the diskstats lookup.
    let resolve = |device: &str| {
        std::fs::canonicalize(device).map_or_else(|_| device.to_owned(), |real| real.to_string_lossy().into_owned())
    };

    let mut disks = Vec::new();
    let mut io_names = Vec::new();
    for entry in filter_mounts(&entries, true, Some(&resolve)) {
        let Some(space) = filesystem_space(&entry.mount_point) else {
            continue;
        };
        let mut disk = DiskMetrics {
            device: entry.device.clone(),
            mount_point: entry.mount_point.clone(),
            filesystem: entry.filesystem.clone(),
            ..DiskMetrics::default()
        };
        apply_space_info(&mut disk, space);
        disks.push(disk);
        io_names.push(diskstats_name_for_device(&entry.canonical_device, &dm_names));
    }
    (disks, io_names)
}

/// Maps device-mapper names to their `dm-N` nodes by reading `<block_dir>/dm-N/dm/name`.
#[cfg(target_os = "linux")]
fn read_dm_names(block_dir: &std::path::Path) -> HashMap<String, String> {
    let mut names = HashMap::new();
    let Ok(nodes) = std::fs::read_dir(block_dir) else {
        return names;
    };
    for node in nodes.flatten() {
        let node_name = node.file_name().to_string_lossy().into_owned();
        if !node_name.starts_with("dm-") {
            continue;
        }
        if let Ok(contents) = std::fs::read_to_string(node.path().join("dm").join("name")) {
            let dm_name = contents.lines().next().unwrap_or_default();
            if !dm_name.is_empty() {
                names.insert(dm_name.to_owned(), node_name);
            }
        }
    }
    names
}

/// `statvfs` sizes of the filesystem mounted at `mount_point`, as `std::filesystem::space` reads them.
// The statvfs fields are u64 on 64-bit Linux and u32 on 32-bit Linux; `u64::from` is right for both.
#[allow(clippy::useless_conversion)]
#[cfg(target_os = "linux")]
fn filesystem_space(mount_point: &str) -> Option<SpaceInfo> {
    use std::ffi::CString;

    let path = CString::new(mount_point).ok()?;
    // SAFETY: `statvfs` is plain data for which all-zero bytes are a valid value.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid NUL-terminated string and `stat` a valid, writable statvfs.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let block = u64::from(stat.f_frsize);
    Some(SpaceInfo {
        capacity: u64::from(stat.f_blocks).saturating_mul(block),
        free: u64::from(stat.f_bfree).saturating_mul(block),
        available: u64::from(stat.f_bavail).saturating_mul(block),
    })
}

#[cfg(target_os = "linux")]
fn read_io_samples() -> HashMap<String, IoSample> {
    let sampled_at = Instant::now();
    match std::fs::read("/proc/diskstats") {
        Ok(bytes) => parse_diskstats(&String::from_utf8_lossy(&bytes), sampled_at),
        Err(_) => HashMap::new(),
    }
}

/// Fixed drives with their sizes. Windows reports no I/O rates, so the name list is empty.
#[cfg(windows)]
fn read_mounts() -> (Vec<DiskMetrics>, Vec<String>) {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

    // SAFETY: GetLogicalDrives takes no arguments and has no preconditions.
    let mask = unsafe { GetLogicalDrives() };
    let mut disks = Vec::new();
    for index in 0..26u8 {
        if mask & (1 << index) == 0 {
            continue;
        }
        let root = format!("{}:\\", char::from(b'A' + index));
        let wide_root: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: `wide_root` is a NUL-terminated UTF-16 string that outlives the call.
        if unsafe { GetDriveTypeW(wide_root.as_ptr()) } != DRIVE_FIXED {
            continue;
        }

        let (mut available, mut capacity, mut free) = (0u64, 0u64, 0u64);
        // SAFETY: `wide_root` is NUL-terminated and the three out-pointers are valid for the call.
        if unsafe { GetDiskFreeSpaceExW(wide_root.as_ptr(), &mut available, &mut capacity, &mut free) } == 0 {
            continue;
        }

        let mut name = [0u16; 261];
        // SAFETY: `wide_root` is NUL-terminated, `name` is writable for its stated length, and
        // the unused optional out-pointers are null.
        let named = unsafe {
            GetVolumeInformationW(
                wide_root.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        } != 0;
        let length = name.iter().position(|&unit| unit == 0).unwrap_or(name.len());
        let filesystem = if named && length > 0 {
            String::from_utf16_lossy(&name[..length])
        } else {
            "unknown".to_owned()
        };

        let mut disk = DiskMetrics {
            device: root.clone(),
            mount_point: root,
            filesystem,
            ..DiskMetrics::default()
        };
        apply_space_info(
            &mut disk,
            SpaceInfo {
                capacity,
                free,
                available,
            },
        );
        disks.push(disk);
    }
    (disks, Vec::new())
}

#[cfg(windows)]
fn read_io_samples() -> HashMap<String, IoSample> {
    HashMap::new()
}
