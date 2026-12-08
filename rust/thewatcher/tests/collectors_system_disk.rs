//! Behaviour of the disk collector (port of `agent_tests/disk_collector_test.cpp`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use thewatcher::collectors::Collector;
use thewatcher::collectors::disk::{
    DiskCollector, IoSample, MountEntry, SpaceInfo, apply_io_rates, apply_space_info, diskstats_name_for_device,
    filter_mounts, parse_diskstats, parse_mount_table, sectors_per_second, unescape_mount_field,
};
use thewatcher::metrics::{DiskMetrics, SystemMetrics};

fn space(capacity: u64, free: u64, available: u64) -> SpaceInfo {
    SpaceInfo {
        capacity,
        free,
        available,
    }
}

#[test]
fn given_a_fresh_disk_collector_when_it_runs_then_every_reported_disk_has_a_mount_point_and_bounded_usage() {
    // GIVEN a fresh DiskCollector on the host
    let mut collector = DiskCollector::new();
    let mut metrics = SystemMetrics::default();

    // WHEN the collector runs once
    collector.update(&mut metrics).unwrap();

    // THEN at least one disk is reported
    assert!(!metrics.disks.is_empty());
    // AND each reported disk has a mount point and bounded usage
    for disk in &metrics.disks {
        assert!(!disk.mount_point.is_empty());
        assert!(disk.total_bytes > 0, "{} has no capacity", disk.mount_point);
        assert!((0.0..=100.0).contains(&disk.usage_percent));
        assert!(disk.used_bytes <= disk.total_bytes);
        assert!(disk.free_bytes <= disk.total_bytes);
    }
    assert_eq!(collector.name(), "disk");
}

#[test]
fn given_a_second_update_when_it_runs_then_the_disk_list_is_replaced_not_appended() {
    // GIVEN a collector that has run once
    let mut collector = DiskCollector::new();
    let mut metrics = SystemMetrics::default();
    collector.update(&mut metrics).unwrap();
    let first = metrics.disks.len();

    // WHEN it runs again into the same snapshot
    collector.update(&mut metrics).unwrap();

    // THEN the vector holds the same number of disks, not double
    assert_eq!(metrics.disks.len(), first);
}

#[cfg(windows)]
#[test]
fn given_the_fixed_drives_windows_exposes_when_the_collector_runs_then_it_reports_the_same_set() {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

    // GIVEN the fixed drives reported by GetLogicalDrives + GetDriveTypeW
    // SAFETY: GetLogicalDrives takes no arguments and has no preconditions.
    let mask = unsafe { GetLogicalDrives() };
    let mut expected: Vec<String> = Vec::new();
    for index in 0..26u32 {
        if mask & (1 << index) == 0 {
            continue;
        }
        let root = format!("{}:\\", char::from(b'A' + index as u8));
        let wide: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call.
        let kind = unsafe { GetDriveTypeW(wide.as_ptr()) };
        if kind == DRIVE_FIXED && std::fs::metadata(&root).is_ok() {
            expected.push(root);
        }
    }

    // WHEN the disk collector runs
    let mut metrics = SystemMetrics::default();
    DiskCollector::new().update(&mut metrics).unwrap();
    let mut actual: Vec<String> = metrics.disks.iter().map(|d| d.mount_point.clone()).collect();

    // THEN it reports the same fixed-drive set
    expected.sort();
    actual.sort();
    assert_eq!(actual, expected);
}

#[test]
fn given_root_reserved_blocks_when_space_is_applied_then_free_is_what_normal_users_can_write() {
    // GIVEN a 100-unit volume with 50 units free, of which 45 are available to normal users
    let mut disk = DiskMetrics::default();

    // WHEN the space info is applied
    apply_space_info(&mut disk, space(100, 50, 45));

    // THEN free is what normal users can write and usage is used / (used + available)
    assert_eq!(disk.total_bytes, 100);
    assert_eq!(disk.free_bytes, 45);
    assert_eq!(disk.used_bytes, 50);
    assert!(disk.usage_percent > 52.6 && disk.usage_percent < 52.7); // 50 / 95
}

#[test]
fn given_a_volume_full_for_normal_users_when_space_is_applied_then_usage_is_one_hundred_percent() {
    // GIVEN a volume that is full for normal users but still has root-reserved blocks
    let mut disk = DiskMetrics::default();

    // WHEN the space info is applied
    apply_space_info(&mut disk, space(1000, 50, 0));

    // THEN usage is 100% and nothing is reported free
    assert_eq!(disk.free_bytes, 0);
    assert_eq!(disk.usage_percent, 100.0);
}

#[test]
fn given_an_empty_volume_when_space_is_applied_then_usage_is_zero_without_dividing_by_zero() {
    // GIVEN an empty or unreadable volume
    let mut disk = DiskMetrics::default();

    // WHEN the space info is applied
    apply_space_info(&mut disk, SpaceInfo::default());

    // THEN usage is 0%
    assert_eq!(disk.usage_percent, 0.0);
}

#[test]
fn given_free_above_capacity_when_space_is_applied_then_values_are_clamped_instead_of_underflowing() {
    // GIVEN a filesystem that reports free above capacity
    let mut disk = DiskMetrics::default();

    // WHEN the space info is applied
    apply_space_info(&mut disk, space(100, 120, 110));

    // THEN free and used are clamped to capacity
    assert_eq!(disk.free_bytes, 100);
    assert_eq!(disk.used_bytes, 0);
    assert_eq!(disk.usage_percent, 0.0);
}

#[test]
fn given_available_above_free_when_space_is_applied_then_available_is_clamped_to_free() {
    // GIVEN a filesystem that reports available above free
    let mut disk = DiskMetrics::default();

    // WHEN the space info is applied
    apply_space_info(&mut disk, space(100, 50, 80));

    // THEN available is clamped to free
    assert_eq!(disk.free_bytes, 50);
    assert_eq!(disk.used_bytes, 50);
    assert_eq!(disk.usage_percent, 50.0);
}

#[test]
fn given_kernel_escapes_when_a_mount_field_is_unescaped_then_each_octal_sequence_becomes_its_character() {
    // GIVEN a field where the kernel escaped a space, tab, newline and backslash (issue #96)
    // WHEN unescaped
    // THEN each octal sequence becomes its character
    assert_eq!(unescape_mount_field(r"/mnt/My\040Disk"), "/mnt/My Disk");
    assert_eq!(unescape_mount_field(r"a\011b\012c\134d"), "a\tb\nc\\d");
}

#[test]
fn given_fields_without_a_complete_octal_escape_when_unescaped_then_they_are_unchanged() {
    // GIVEN fields without a complete three-digit octal escape
    // WHEN / THEN they are returned unchanged
    assert_eq!(unescape_mount_field("/plain/path"), "/plain/path");
    assert_eq!(unescape_mount_field(r"trailing\04"), r"trailing\04");
    assert_eq!(unescape_mount_field(r"bad\9zz"), r"bad\9zz");
    assert_eq!(unescape_mount_field(""), "");
}

#[test]
fn given_mount_table_text_when_parsed_then_good_lines_become_decoded_entries_and_bad_lines_are_skipped() {
    // GIVEN mount table text with an escaped mount point and a short line (issue #96)
    let text = "/dev/sda1 / ext4 rw,relatime 0 0\n\
                /dev/sdb1 /mnt/My\\040Disk ext4 rw 0 0\n\
                garbage\n\
                tmpfs /run tmpfs rw 0 0\n";

    // WHEN it is parsed
    let entries = parse_mount_table(text);

    // THEN well-formed lines become entries with decoded paths
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].device, "/dev/sda1");
    assert_eq!(entries[0].mount_point, "/");
    assert_eq!(entries[0].filesystem, "ext4");
    assert_eq!(entries[1].mount_point, "/mnt/My Disk");
    assert_eq!(entries[2].filesystem, "tmpfs");
}

#[test]
fn given_an_ubuntu_like_mount_table_when_filtered_then_only_the_first_mount_of_each_real_block_device_remains() {
    // GIVEN snaps, pseudo filesystems and a bind mount (issue #96)
    let entries = parse_mount_table(
        "/dev/mapper/vg-root / ext4 rw 0 0\n\
         proc /proc proc rw 0 0\n\
         tmpfs /run tmpfs rw 0 0\n\
         /dev/loop3 /snap/core/1 squashfs ro 0 0\n\
         /dev/loop4 /snap/lxd/2 ext4 ro 0 0\n\
         /dev/sda2 /boot ext4 rw 0 0\n\
         /dev/mapper/vg-root /srv/bind ext4 rw 0 0\n\
         /dev/sdc1 /media/cd squashfs ro 0 0\n",
    );

    // WHEN the mounts are filtered with a block device required
    let kept = filter_mounts(&entries, true, None);

    // THEN only / and /boot remain
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[0].mount_point, "/");
    assert_eq!(kept[1].mount_point, "/boot");
}

#[test]
fn given_bsd_style_mounts_when_filtered_without_the_dev_requirement_then_zfs_datasets_survive() {
    // GIVEN BSD-style mounts where ZFS datasets are not under /dev
    let entries = parse_mount_table(
        "zroot/ROOT/default / zfs rw 0 0\n\
         devfs /dev devfs rw 0 0\n\
         /dev/gpt/efiboot0 /boot/efi msdosfs rw 0 0\n\
         /usr/jails/base /jail/base nullfs rw 0 0\n\
         fdescfs /dev/fd fdescfs rw 0 0\n",
    );

    // WHEN the mounts are filtered without requiring a /dev prefix
    let kept = filter_mounts(&entries, false, None);

    // THEN real filesystems stay and pseudo filesystems are dropped
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[0].device, "zroot/ROOT/default");
    assert_eq!(kept[1].mount_point, "/boot/efi");
}

#[test]
fn given_a_device_mapper_name_table_when_mapping_devices_then_aliases_resolve_to_their_diskstats_name() {
    // GIVEN a name table read from /sys/block/dm-N/dm/name
    let dm_names: HashMap<String, String> = [("vg-root", "dm-0"), ("vg-home", "dm-1")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    // WHEN the device is a /dev/mapper alias
    // THEN it maps to the dm-N diskstats name
    assert_eq!(diskstats_name_for_device("/dev/mapper/vg-root", &dm_names), "dm-0");
    assert_eq!(diskstats_name_for_device("/dev/mapper/vg-home", &dm_names), "dm-1");

    // WHEN the device is a plain block device or already a dm node
    // THEN its basename is used
    assert_eq!(diskstats_name_for_device("/dev/sda1", &dm_names), "sda1");
    assert_eq!(diskstats_name_for_device("/dev/dm-0", &dm_names), "dm-0");
    assert_eq!(
        diskstats_name_for_device("/dev/nvme0n1p2", &HashMap::new()),
        "nvme0n1p2"
    );
}

/// Stands in for realpath(): udev aliases resolve to the kernel node.
fn resolve(device: &str) -> String {
    match device {
        "/dev/disk/by-uuid/aaaa" | "/dev/mapper/vg-root" => "/dev/dm-0",
        "/dev/disk/by-id/snap-core" => "/dev/loop7",
        "/dev/disk/by-label/data" => "/dev/sdb1",
        other => other,
    }
    .to_string()
}

#[test]
fn given_one_volume_mounted_through_three_aliases_when_filtered_with_a_resolver_then_it_is_reported_once() {
    // GIVEN one volume mounted three times through different alias names (issue #96)
    let entries = parse_mount_table(
        "/dev/mapper/vg-root / ext4 rw 0 0\n\
         /dev/disk/by-uuid/aaaa /srv/again ext4 rw 0 0\n\
         /dev/dm-0 /srv/third ext4 rw 0 0\n",
    );

    // WHEN the mounts are filtered with a resolver
    let kept = filter_mounts(&entries, true, Some(&resolve));

    // THEN only the first mount remains and it keeps the device string from the mount table
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].mount_point, "/");
    assert_eq!(kept[0].device, "/dev/mapper/vg-root");
    assert_eq!(kept[0].canonical_device, "/dev/dm-0");
}

#[test]
fn given_an_alias_of_a_loop_device_when_filtered_with_a_resolver_then_the_loop_mount_is_excluded() {
    // GIVEN a by-id alias that resolves to a loop device and a by-label alias that resolves to a disk
    let entries = parse_mount_table(
        "/dev/disk/by-id/snap-core /snap/core/1 ext4 ro 0 0\n\
         /dev/disk/by-label/data /data ext4 rw 0 0\n",
    );

    // WHEN the mounts are filtered with a resolver
    let kept = filter_mounts(&entries, true, Some(&resolve));

    // THEN the loop-backed mount is excluded and the disk is kept
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].mount_point, "/data");
    assert_eq!(kept[0].canonical_device, "/dev/sdb1");
}

#[test]
fn given_no_resolver_when_a_device_is_filtered_then_its_canonical_device_is_the_device_itself() {
    // GIVEN no resolver
    // WHEN a device is filtered
    let kept = filter_mounts(&parse_mount_table("/dev/sda1 / ext4 rw 0 0\n"), true, None);

    // THEN its canonical device is the device itself
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].canonical_device, "/dev/sda1");
}

#[test]
fn given_a_mount_that_is_not_a_block_device_when_filtered_with_the_requirement_then_it_is_dropped() {
    // GIVEN a network filesystem
    let entries = vec![MountEntry {
        device: "server:/export".into(),
        mount_point: "/mnt/nfs".into(),
        filesystem: "nfs4".into(),
        canonical_device: String::new(),
    }];

    // WHEN filtered requiring /dev devices
    // THEN it is dropped
    assert!(filter_mounts(&entries, true, None).is_empty());
}

const DISKSTATS: &str = "   8       0 sda 100 5 2000 30 200 10 4000 60 0 50 90\n\
   8       1 sda1 90 5 1800 25 190 10 3800 55 0 45 80\n\
 253       0 dm-0 80 0 1600 20 150 0 3000 40 0 35 60\n\
bad line\n";

#[test]
fn given_diskstats_text_when_parsed_then_sector_counters_are_keyed_by_device_name() {
    // GIVEN /proc/diskstats text
    let now = Instant::now();

    // WHEN parsed
    let samples = parse_diskstats(DISKSTATS, now);

    // THEN read and write sectors are keyed by device and bad lines are skipped
    assert_eq!(samples.len(), 3);
    assert_eq!(samples["sda"].read_sectors, 2000);
    assert_eq!(samples["sda"].write_sectors, 4000);
    assert_eq!(samples["dm-0"].read_sectors, 1600);
    assert_eq!(samples["dm-0"].write_sectors, 3000);
    assert_eq!(samples["sda1"].sampled_at, now);
}

#[test]
fn given_sector_counters_when_converted_then_rates_use_512_byte_sectors_over_the_elapsed_time() {
    // GIVEN 2000 sectors in 2 seconds
    // WHEN / THEN 512 000 bytes per second
    assert_eq!(sectors_per_second(1000, 3000, 2.0), 512_000);
}

#[test]
fn given_a_reset_counter_or_no_elapsed_time_when_converted_then_the_rate_is_zero() {
    // GIVEN counters that went backwards or zero elapsed time
    // WHEN / THEN 0
    assert_eq!(sectors_per_second(3000, 1000, 2.0), 0);
    assert_eq!(sectors_per_second(1000, 3000, 0.0), 0);
}

fn io(read: u64, write: u64, at: Instant) -> IoSample {
    IoSample {
        read_sectors: read,
        write_sectors: write,
        sampled_at: at,
    }
}

#[test]
fn given_a_previous_and_current_sample_when_rates_are_applied_then_each_disk_gets_its_own_rates() {
    // GIVEN two mounts and samples taken two seconds apart
    let t0 = Instant::now();
    let mut disks = vec![DiskMetrics::default(), DiskMetrics::default()];
    let names = vec!["sda1".to_string(), "dm-0".to_string()];
    let previous = HashMap::from([
        ("sda1".to_string(), io(0, 0, t0)),
        ("dm-0".to_string(), io(100, 100, t0)),
    ]);
    let current = HashMap::from([
        ("sda1".to_string(), io(2000, 1000, t0 + Duration::from_secs(2))),
        ("dm-0".to_string(), io(100, 300, t0 + Duration::from_secs(2))),
    ]);

    // WHEN rates are applied
    apply_io_rates(&mut disks, &names, &previous, &current);

    // THEN rates are sectors * 512 / elapsed
    assert_eq!(disks[0].read_bytes_per_sec, 512_000);
    assert_eq!(disks[0].write_bytes_per_sec, 256_000);
    assert_eq!(disks[1].read_bytes_per_sec, 0);
    assert_eq!(disks[1].write_bytes_per_sec, 51_200);
}

#[test]
fn given_no_previous_sample_when_rates_are_applied_then_the_first_update_reports_zero_rates() {
    // GIVEN a disk with no previous sample
    let t0 = Instant::now();
    let mut disks = vec![DiskMetrics::default()];
    let current = HashMap::from([("sda1".to_string(), io(2000, 1000, t0))]);

    // WHEN rates are applied
    apply_io_rates(&mut disks, &["sda1".to_string()], &HashMap::new(), &current);

    // THEN rates stay 0
    assert_eq!((disks[0].read_bytes_per_sec, disks[0].write_bytes_per_sec), (0, 0));
}

#[test]
fn given_a_device_missing_from_diskstats_when_rates_are_applied_then_its_rates_stay_zero() {
    // GIVEN a mount whose device is not in the samples
    let t0 = Instant::now();
    let mut disks = vec![DiskMetrics::default()];
    let samples = HashMap::from([("sdb".to_string(), io(1, 1, t0))]);

    // WHEN rates are applied
    apply_io_rates(&mut disks, &["sda1".to_string()], &samples, &samples);

    // THEN nothing is reported and nothing panics
    assert_eq!(disks[0].read_bytes_per_sec, 0);
}
