//! Behaviour of the memory collector (port of `agent_tests/memory_collector_test.cpp`).

use thewatcher::collectors::Collector;
use thewatcher::collectors::memory::{
    MemoryCollector, SwapUsage, apply_meminfo, apply_physical_memory, memory_usage_percent, parse_meminfo,
    swap_usage_from_free, swap_usage_from_used,
};
use thewatcher::metrics::{MemoryMetrics, SystemMetrics};

const GIB: u64 = 1024 * 1024 * 1024;

fn assert_close(actual: f64, expected: f64) {
    assert!((actual - expected).abs() < 1e-9, "expected {expected}, got {actual}");
}

#[test]
fn given_8_gib_of_swap_with_2_gib_used_when_built_from_total_and_used_then_free_is_the_remainder() {
    // GIVEN a host with 8 GiB of swap of which 2 GiB is in use
    // WHEN built from total and used
    let swap = swap_usage_from_used(8 * GIB, 2 * GIB);
    // THEN free is the remainder
    assert_eq!(
        swap,
        SwapUsage {
            total: 8 * GIB,
            used: 2 * GIB,
            free: 6 * GIB
        }
    );
}

#[test]
fn given_8_gib_of_swap_with_6_gib_free_when_built_from_total_and_free_then_used_is_the_remainder() {
    // GIVEN the same host described by its free swap
    // WHEN built from total and free
    let swap = swap_usage_from_free(8 * GIB, 6 * GIB);
    // THEN used is the remainder
    assert_eq!(
        swap,
        SwapUsage {
            total: 8 * GIB,
            used: 2 * GIB,
            free: 6 * GIB
        }
    );
}

#[test]
fn given_no_swap_when_the_kernel_reports_a_nonzero_value_then_swap_is_zero_zero_zero() {
    // GIVEN a host with no swap configured
    // WHEN the kernel still reports a non-zero reservation or free value
    // THEN swap is reported as 0/0/0
    assert_eq!(swap_usage_from_used(0, 5000), SwapUsage::default());
    assert_eq!(swap_usage_from_free(0, 5000), SwapUsage::default());
}

#[test]
fn given_used_larger_than_total_when_built_from_used_then_used_is_clamped_and_free_is_zero() {
    // GIVEN a used value larger than the total
    // WHEN
    let swap = swap_usage_from_used(100, 400);
    // THEN
    assert_eq!(
        swap,
        SwapUsage {
            total: 100,
            used: 100,
            free: 0
        }
    );
}

#[test]
fn given_free_larger_than_total_when_built_from_free_then_free_is_clamped_and_used_is_zero() {
    // GIVEN a free value larger than the total (Windows commit-limit style)
    // WHEN
    let swap = swap_usage_from_free(100, 400);
    // THEN
    assert_eq!(
        swap,
        SwapUsage {
            total: 100,
            used: 0,
            free: 100
        }
    );
}

#[test]
fn given_a_zero_total_when_usage_is_calculated_then_it_is_zero_percent() {
    assert_close(memory_usage_percent(0, 0), 0.0);
}

#[test]
fn given_half_the_memory_available_when_usage_is_calculated_then_it_is_fifty_percent() {
    assert_close(memory_usage_percent(1000, 500), 50.0);
}

#[test]
fn given_available_above_total_when_usage_is_calculated_then_it_is_zero_not_negative() {
    assert_close(memory_usage_percent(1000, 2000), 0.0);
}

const MEMINFO: &str = "MemTotal:       16000000 kB\n\
MemFree:         2000000 kB\n\
MemAvailable:    9000000 kB\n\
Buffers:          500000 kB\n\
Cached:          5000000 kB\n\
SwapCached:            0 kB\n\
SReclaimable:     300000 kB\n\
SwapTotal:       4000000 kB\n\
SwapFree:        3000000 kB\n\
HugePages_Total:       0\n\
Hugepagesize:       2048 kB\n";

#[test]
fn given_meminfo_text_when_parsed_then_the_needed_fields_are_converted_from_kib_to_bytes() {
    // GIVEN /proc/meminfo text
    // WHEN parsed
    let info = parse_meminfo(MEMINFO);

    // THEN each field is in bytes
    assert_eq!(info.mem_total, 16_000_000 * 1024);
    assert_eq!(info.mem_free, 2_000_000 * 1024);
    assert_eq!(info.mem_available, 9_000_000 * 1024);
    assert_eq!(info.buffers, 500_000 * 1024);
    assert_eq!(info.cached, 5_000_000 * 1024);
    assert_eq!(info.sreclaimable, 300_000 * 1024);
    assert_eq!(info.swap_total, 4_000_000 * 1024);
    assert_eq!(info.swap_free, 3_000_000 * 1024);
}

#[test]
fn given_meminfo_with_odd_lines_when_parsed_then_unknown_and_malformed_lines_are_ignored() {
    // GIVEN meminfo with a missing field, a blank line and a non-numeric value
    let text = "MemTotal: 1000 kB\n\nMemFree: lots kB\nJunk\nMemAvailable: 400 kB\n";

    // WHEN parsed
    let info = parse_meminfo(text);

    // THEN good lines are read and the rest default to 0
    assert_eq!(info.mem_total, 1000 * 1024);
    assert_eq!(info.mem_available, 400 * 1024);
    assert_eq!(info.mem_free, 0);
    assert_eq!(info.swap_total, 0);
}

#[test]
fn given_meminfo_when_applied_then_used_excludes_free_buffers_and_cache_and_swap_uses_free() {
    // GIVEN parsed meminfo
    let info = parse_meminfo(MEMINFO);
    let mut memory = MemoryMetrics::default();

    // WHEN applied
    apply_meminfo(&mut memory, &info);

    // THEN the figures follow the C++ collector's definitions
    let kib = 1024;
    assert_eq!(memory.total_bytes, 16_000_000 * kib);
    assert_eq!(memory.free_bytes, 2_000_000 * kib);
    assert_eq!(memory.available_bytes, 9_000_000 * kib);
    assert_eq!(memory.buffers_bytes, 500_000 * kib);
    assert_eq!(memory.cached_bytes, (5_000_000 + 300_000) * kib);
    assert_eq!(
        memory.used_bytes,
        (16_000_000 - 2_000_000 - 500_000 - 5_000_000 - 300_000) * kib
    );
    assert_close(memory.usage_percent, 100.0 * 7_000_000.0 / 16_000_000.0);
    assert_eq!(memory.swap_total_bytes, 4_000_000 * kib);
    assert_eq!(memory.swap_free_bytes, 3_000_000 * kib);
    assert_eq!(memory.swap_used_bytes, 1_000_000 * kib);
}

#[test]
fn given_a_cache_larger_than_the_remainder_when_applied_then_used_is_zero_instead_of_wrapping() {
    // GIVEN a container reporting more cache than used memory
    let info = parse_meminfo("MemTotal: 100 kB\nMemFree: 10 kB\nBuffers: 20 kB\nCached: 500 kB\n");
    let mut memory = MemoryMetrics::default();

    // WHEN applied
    apply_meminfo(&mut memory, &info);

    // THEN used saturates at 0
    assert_eq!(memory.used_bytes, 0);
}

#[test]
fn given_a_host_without_swap_when_meminfo_is_applied_then_swap_is_zero() {
    // GIVEN meminfo with no SwapTotal and a stray SwapFree
    let info = parse_meminfo("MemTotal: 100 kB\nSwapFree: 50 kB\n");
    let mut memory = MemoryMetrics::default();

    // WHEN applied
    apply_meminfo(&mut memory, &info);

    // THEN swap is 0/0/0
    assert_eq!(
        (memory.swap_total_bytes, memory.swap_used_bytes, memory.swap_free_bytes),
        (0, 0, 0)
    );
}

#[test]
fn given_windows_memory_status_when_applied_then_free_and_available_are_the_same_and_load_is_the_percent() {
    // GIVEN a Windows status of 16 GiB total, 4 GiB available, 75% load
    let mut memory = MemoryMetrics::default();

    // WHEN applied
    apply_physical_memory(&mut memory, 16 * GIB, 4 * GIB, 75);

    // THEN used is total - available and the percent is the OS-reported load
    assert_eq!(memory.total_bytes, 16 * GIB);
    assert_eq!(memory.free_bytes, 4 * GIB);
    assert_eq!(memory.available_bytes, 4 * GIB);
    assert_eq!(memory.used_bytes, 12 * GIB);
    assert_close(memory.usage_percent, 75.0);
    assert_eq!(memory.cached_bytes, 0);
    assert_eq!(memory.buffers_bytes, 0);
}

#[test]
fn given_a_fresh_memory_collector_when_it_runs_then_physical_memory_and_swap_are_consistent() {
    // GIVEN a fresh MemoryCollector
    let mut collector = MemoryCollector::new();
    let mut metrics = SystemMetrics::default();

    // WHEN the collector runs
    collector.update(&mut metrics).unwrap();
    let m = &metrics.memory;

    // THEN physical memory is non-zero and consistent
    assert!(m.total_bytes > 0);
    assert!(m.used_bytes <= m.total_bytes);
    assert!(m.free_bytes <= m.total_bytes);
    assert!(m.available_bytes <= m.total_bytes);
    assert!((0.0..=100.0).contains(&m.usage_percent));
    // AND swap never underflows
    assert!(m.swap_used_bytes <= m.swap_total_bytes);
    assert!(m.swap_free_bytes <= m.swap_total_bytes);
    assert_eq!(m.swap_used_bytes + m.swap_free_bytes, m.swap_total_bytes);
    assert_eq!(collector.name(), "memory");
}
