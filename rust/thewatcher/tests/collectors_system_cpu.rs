//! Behaviour of the CPU collector (port of `agent_tests/cpu_collector_test.cpp`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use thewatcher::collectors::Collector;
use thewatcher::collectors::cpu::{
    CpuCollector, MIN_SAMPLE_INTERVAL, TickSample, UsageTracker, cpu_percent_from_delta, parse_loadavg, parse_proc_stat,
};
use thewatcher::metrics::SystemMetrics;

fn assert_close(actual: f64, expected: f64) {
    assert!((actual - expected).abs() < 1e-9, "expected {expected}, got {actual}");
}

fn sample(idle: u64, total: u64, core: &[(u64, u64)], at: Instant) -> TickSample {
    TickSample {
        idle,
        total,
        core_idle: core.iter().map(|c| c.0).collect(),
        core_total: core.iter().map(|c| c.1).collect(),
        sampled_at: at,
    }
}

#[test]
fn given_half_of_the_ticks_idle_when_percent_is_calculated_then_usage_is_fifty() {
    // GIVEN two samples where half of the elapsed ticks were idle
    // WHEN the percentage is calculated
    let percent = cpu_percent_from_delta(100, 200, 150, 300);
    // THEN usage is 50 percent
    assert_close(percent, 50.0);
}

#[test]
fn given_no_idle_ticks_when_percent_is_calculated_then_usage_is_one_hundred() {
    // GIVEN two samples with no idle ticks
    // WHEN / THEN
    assert_close(cpu_percent_from_delta(10, 100, 10, 200), 100.0);
}

#[test]
fn given_all_idle_ticks_when_percent_is_calculated_then_usage_is_zero() {
    // GIVEN two samples that are all idle
    // WHEN / THEN
    assert_close(cpu_percent_from_delta(0, 0, 100, 100), 0.0);
}

#[test]
fn given_identical_samples_when_percent_is_calculated_then_usage_is_zero_without_dividing_by_zero() {
    // GIVEN identical samples (no ticks elapsed)
    // WHEN / THEN
    assert_close(cpu_percent_from_delta(5, 10, 5, 10), 0.0);
}

#[test]
fn given_counters_that_went_backwards_when_percent_is_calculated_then_usage_is_zero() {
    // GIVEN counters that wrapped or were reset
    // WHEN / THEN usage is 0 instead of a huge unsigned delta
    assert_close(cpu_percent_from_delta(500, 1000, 100, 200), 0.0);
    assert_close(cpu_percent_from_delta(100, 1000, 50, 2000), 0.0);
}

#[test]
fn given_idle_delta_larger_than_total_delta_when_percent_is_calculated_then_usage_is_clamped() {
    // GIVEN an idle delta larger than the total delta
    // WHEN
    let percent = cpu_percent_from_delta(0, 0, 200, 100);
    // THEN usage stays within 0 to 100
    assert!((0.0..=100.0).contains(&percent));
}

#[test]
fn given_counters_near_the_64_bit_limit_when_percent_is_calculated_then_there_is_no_overflow() {
    // GIVEN counters near u64::MAX
    let big = u64::MAX - 10;
    // WHEN / THEN
    assert_close(cpu_percent_from_delta(big - 100, big - 50, big - 75, big), 50.0);
}

#[test]
fn given_proc_stat_text_when_parsed_then_idle_includes_iowait_and_total_sums_every_field() {
    // GIVEN /proc/stat text with an aggregate row, two cores and unrelated rows
    let text = "cpu  100 10 50 800 40 5 5 2 0 0\n\
                cpu0 60 5 25 400 20 3 2 1 0 0\n\
                cpu1 40 5 25 400 20 2 3 1 0 0\n\
                intr 12345 1 2 3\n\
                ctxt 999\n";
    let at = Instant::now();

    // WHEN it is parsed
    let parsed = parse_proc_stat(text, at);

    // THEN idle is idle + iowait and total is the sum of the eight tick fields
    assert_eq!(parsed.idle, 840);
    assert_eq!(parsed.total, 100 + 10 + 50 + 800 + 40 + 5 + 5 + 2);
    assert_eq!(parsed.core_idle, vec![420, 420]);
    assert_eq!(
        parsed.core_total,
        vec![60 + 5 + 25 + 400 + 20 + 3 + 2 + 1, 40 + 5 + 25 + 400 + 20 + 2 + 3 + 1]
    );
    assert_eq!(parsed.sampled_at, at);
}

#[test]
fn given_a_cpu_row_after_a_non_cpu_row_when_parsed_then_parsing_stops_at_the_first_other_row() {
    // GIVEN a stray cpu-looking row after the cpu block
    let text = "cpu 1 1 1 1 1 1 1 1\ncpu0 1 1 1 1 1 1 1 1\nintr 5\ncpu7 9 9 9 9 9 9 9 9\n";

    // WHEN parsed
    let parsed = parse_proc_stat(text, Instant::now());

    // THEN only the leading block is read
    assert_eq!(parsed.core_total.len(), 1);
}

#[test]
fn given_an_old_kernel_with_four_tick_fields_when_parsed_then_missing_fields_count_as_zero() {
    // GIVEN a row with only user, nice, system and idle
    // WHEN
    let parsed = parse_proc_stat("cpu 10 0 5 85\n", Instant::now());

    // THEN the total is the sum of what is present
    assert_eq!(parsed.idle, 85);
    assert_eq!(parsed.total, 100);
}

#[test]
fn given_empty_proc_stat_when_parsed_then_the_sample_is_marked_unavailable() {
    // GIVEN no /proc/stat content
    // WHEN / THEN total is 0, the "unavailable" marker
    assert_eq!(parse_proc_stat("", Instant::now()).total, 0);
}

#[test]
fn given_proc_loadavg_text_when_parsed_then_three_load_averages_are_returned() {
    // GIVEN /proc/loadavg text
    // WHEN
    let load = parse_loadavg("0.52 1.25 3.00 2/345 6789\n");
    // THEN
    assert_eq!(load, Some([0.52, 1.25, 3.00]));
}

#[test]
fn given_malformed_loadavg_when_parsed_then_nothing_is_returned() {
    // GIVEN loadavg text that is empty, non-numeric or short
    // WHEN / THEN
    assert_eq!(parse_loadavg(""), None);
    assert_eq!(parse_loadavg("0.5 abc 1.0"), None);
    assert_eq!(parse_loadavg("0.5 1.0"), None);
}

#[test]
fn given_a_tracker_without_a_baseline_when_a_sample_arrives_then_it_becomes_the_baseline_without_a_result() {
    // GIVEN a fresh tracker
    let mut tracker = UsageTracker::new();
    assert!(!tracker.is_primed());
    let t0 = Instant::now();

    // WHEN the first sample is observed
    let accepted = tracker.observe(sample(100, 200, &[(50, 100)], t0));

    // THEN it is primed but has no usage yet
    assert!(accepted);
    assert!(tracker.is_primed());
    assert_close(tracker.usage_percent(), 0.0);
    assert!(tracker.per_core_usage().is_empty());
}

#[test]
fn given_an_unavailable_sample_when_observed_then_it_is_rejected_and_state_is_unchanged() {
    // GIVEN a primed tracker
    let t0 = Instant::now();
    let mut tracker = UsageTracker::new();
    tracker.observe(sample(100, 200, &[], t0));

    // WHEN a sample with total 0 arrives
    let accepted = tracker.observe(sample(0, 0, &[], t0 + Duration::from_secs(1)));

    // THEN it is rejected and the baseline still works for the next real sample
    assert!(!accepted);
    tracker.observe(sample(150, 300, &[], t0 + Duration::from_secs(2)));
    assert_close(tracker.usage_percent(), 50.0);
}

#[test]
fn given_a_baseline_when_a_later_sample_arrives_then_total_and_per_core_usage_are_computed() {
    // GIVEN a baseline with two cores
    let t0 = Instant::now();
    let mut tracker = UsageTracker::new();
    tracker.observe(sample(100, 200, &[(50, 100), (50, 100)], t0));

    // WHEN a sample 200 ms later arrives with core 0 half busy and core 1 fully busy
    tracker.observe(sample(
        150,
        300,
        &[(100, 200), (50, 200)],
        t0 + Duration::from_millis(200),
    ));

    // THEN each figure is derived from its own delta
    assert_close(tracker.usage_percent(), 50.0);
    assert_eq!(tracker.per_core_usage().len(), 2);
    assert_close(tracker.per_core_usage()[0], 50.0);
    assert_close(tracker.per_core_usage()[1], 100.0);
}

#[test]
fn given_a_result_when_a_sample_arrives_too_soon_then_the_previous_result_is_reported_again() {
    // GIVEN a tracker that has produced a 50% result
    let t0 = Instant::now();
    let mut tracker = UsageTracker::new();
    tracker.observe(sample(100, 200, &[], t0));
    tracker.observe(sample(150, 300, &[], t0 + Duration::from_millis(200)));

    // WHEN another sample arrives only 10 ms later, with all-busy ticks
    tracker.observe(sample(150, 400, &[], t0 + Duration::from_millis(210)));

    // THEN the delta is treated as noise and the old result stands
    assert_close(tracker.usage_percent(), 50.0);
}

#[test]
fn given_a_too_soon_sample_when_the_next_one_is_due_then_it_is_measured_against_the_old_baseline() {
    // GIVEN a primed tracker and a too-soon sample that is ignored
    let t0 = Instant::now();
    let mut tracker = UsageTracker::new();
    tracker.observe(sample(0, 100, &[], t0));
    tracker.observe(sample(0, 150, &[], t0 + Duration::from_millis(10)));

    // WHEN a sample past the interval arrives
    tracker.observe(sample(100, 300, &[], t0 + Duration::from_millis(150)));

    // THEN the delta spans from the original baseline: 200 total, 100 idle
    assert_close(tracker.usage_percent(), 50.0);
}

#[test]
fn given_a_young_baseline_and_no_result_when_asked_how_long_to_settle_then_the_remainder_is_returned() {
    // GIVEN a baseline taken 30 ms ago and no result yet
    let t0 = Instant::now();
    let mut tracker = UsageTracker::new();
    tracker.observe(sample(0, 100, &[], t0));

    // WHEN asked at t0 + 30 ms
    let delay = tracker.settle_delay(t0 + Duration::from_millis(30));

    // THEN the wait tops the baseline's age up to the minimum interval
    assert_eq!(delay, MIN_SAMPLE_INTERVAL - Duration::from_millis(30));
    assert_eq!(tracker.settle_delay(t0 + Duration::from_secs(1)), Duration::ZERO);
}

#[test]
fn given_a_tracker_with_a_result_when_asked_how_long_to_settle_then_no_wait_is_needed() {
    // GIVEN a tracker that already has a result
    let t0 = Instant::now();
    let mut tracker = UsageTracker::new();
    tracker.observe(sample(0, 100, &[], t0));
    tracker.observe(sample(0, 200, &[], t0 + Duration::from_millis(500)));

    // WHEN / THEN
    assert_eq!(tracker.settle_delay(t0 + Duration::from_millis(501)), Duration::ZERO);
}

#[test]
fn given_a_counter_reset_when_a_sample_arrives_then_usage_is_zero_rather_than_garbage() {
    // GIVEN a baseline and a later sample whose counters went backwards
    let t0 = Instant::now();
    let mut tracker = UsageTracker::new();
    tracker.observe(sample(500, 1000, &[(500, 1000)], t0));
    tracker.observe(sample(100, 200, &[(100, 200)], t0 + Duration::from_millis(200)));

    // THEN usage is 0 for the total and for the core
    assert_close(tracker.usage_percent(), 0.0);
    assert_close(tracker.per_core_usage()[0], 0.0);
}

/// Keeps one core busy until dropped so CPU usage is measurably non-zero.
struct BusyLoad {
    running: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl BusyLoad {
    fn start() -> Self {
        let running = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&running);
        let worker = thread::spawn(move || {
            let mut sink = 0u64;
            while flag.load(Ordering::Relaxed) {
                sink = std::hint::black_box(sink.wrapping_add(1));
            }
        });
        Self {
            running,
            worker: Some(worker),
        }
    }
}

impl Drop for BusyLoad {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn given_a_busy_host_and_a_new_collector_when_updated_once_then_usage_is_real_and_cores_are_counted() {
    // GIVEN a busy host and a brand new collector
    let _load = BusyLoad::start();
    let mut collector = CpuCollector::new();
    let mut metrics = SystemMetrics::default();

    // WHEN update is called for the first time
    collector.update(&mut metrics).unwrap();

    // THEN usage is non-zero and within 0 to 100, and the logical core count is reported
    assert!(
        metrics.cpu.usage_percent > 0.0,
        "usage was {}",
        metrics.cpu.usage_percent
    );
    assert!(metrics.cpu.usage_percent <= 100.0);
    assert!(metrics.cpu.num_logical_cores > 0);
}

#[test]
fn given_a_replaced_collector_when_the_new_one_updates_once_then_it_does_not_report_zero() {
    // GIVEN a busy host where an old collector was dropped (restart)
    let _load = BusyLoad::start();
    {
        let mut old = CpuCollector::new();
        old.update(&mut SystemMetrics::default()).unwrap();
    }

    // WHEN the replacement updates once
    let mut collector = CpuCollector::new();
    let mut fresh = SystemMetrics::default();
    collector.update(&mut fresh).unwrap();

    // THEN it does not report 0 percent
    assert!(fresh.cpu.usage_percent > 0.0);
}

#[test]
fn given_a_collector_updated_back_to_back_when_inspected_then_values_stay_plausible() {
    // GIVEN a collector updated several times in quick succession
    let mut collector = CpuCollector::new();
    let mut metrics = SystemMetrics::default();
    for _ in 0..3 {
        collector.update(&mut metrics).unwrap();
    }

    // THEN usage and per-core values are within 0 to 100 and load averages are not negative
    assert!((0.0..=100.0).contains(&metrics.cpu.usage_percent));
    assert!(
        metrics
            .cpu
            .per_core_usage
            .iter()
            .all(|core| (0.0..=100.0).contains(core))
    );
    assert!(metrics.cpu.load_avg_1m >= 0.0);
    assert!(metrics.cpu.load_avg_5m >= 0.0);
    assert!(metrics.cpu.load_avg_15m >= 0.0);
    assert_eq!(collector.name(), "cpu");
}
