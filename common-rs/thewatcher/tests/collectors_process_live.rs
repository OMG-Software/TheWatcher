//! The process collector against the live process table of the machine running
//! the tests (Linux: /proc, Windows: Toolhelp32).

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use thewatcher::collector_config::ProcessWatchConfig;
use thewatcher::collectors::Collector;
use thewatcher::collectors::process::ProcessCollector;
use thewatcher::metrics::{ProcessInfo, SystemMetrics};

/// A limit larger than any process table, to list everything.
const ALL: i32 = 100_000;

fn collect(collector: &mut ProcessCollector) -> Vec<ProcessInfo> {
    let mut metrics = SystemMetrics::default();
    collector.update(&mut metrics).expect("the process table can be read");
    metrics.top_processes
}

fn find(processes: &[ProcessInfo], pid: u32) -> Option<&ProcessInfo> {
    processes.iter().find(|p| p.pid == pid)
}

/// Starts a child that idles for a few seconds and kills it on drop.
struct IdleChild(Child);

impl IdleChild {
    fn start() -> Self {
        #[cfg(windows)]
        let child = {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            Command::new("ping.exe")
                .args(["-n", "8", "127.0.0.1"])
                .creation_flags(CREATE_NO_WINDOW)
                .stdout(Stdio::null())
                .spawn()
        };
        #[cfg(not(windows))]
        let child = Command::new("sleep").arg("8").stdout(Stdio::null()).spawn();
        Self(child.expect("an idle child process starts"))
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for IdleChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn given_the_live_process_table_when_updated_then_this_test_process_is_listed_with_its_details() {
    // GIVEN a collector with a limit large enough to list everything
    let mut collector = ProcessCollector::new(ALL);

    // WHEN it updates
    let processes = collect(&mut collector);

    // THEN this process is listed with a name, a status, a thread and memory
    let me = find(&processes, std::process::id()).expect("this process is listed");
    assert!(!me.name.is_empty());
    assert!(!me.status.is_empty());
    assert!(me.num_threads >= 1, "threads: {}", me.num_threads);
    assert!(me.memory_rss_bytes > 0);
    assert!(me.memory_vms_bytes > 0);
    #[cfg(target_os = "linux")]
    assert!(!me.username.is_empty());
}

#[test]
fn given_a_limit_when_updated_then_no_more_than_that_many_unwatched_processes_are_reported() {
    // GIVEN a limit of three and no watches
    let mut collector = ProcessCollector::new(3);

    // WHEN it updates
    let processes = collect(&mut collector);

    // THEN at most three are reported
    assert!(processes.len() <= 3, "{} reported", processes.len());
    assert!(!processes.is_empty());
}

#[test]
fn given_a_new_limit_when_set_then_the_next_update_uses_it() {
    // GIVEN a collector reporting up to five
    let mut collector = ProcessCollector::new(5);
    assert!(collect(&mut collector).len() <= 5);

    // WHEN the limit is lowered to one
    collector.set_limit(1);

    // THEN only one process is reported
    assert_eq!(collect(&mut collector).len(), 1);
}

#[test]
fn given_the_first_update_when_nothing_was_sampled_before_then_every_cpu_percent_is_zero() {
    // GIVEN a collector that has never sampled
    let mut collector = ProcessCollector::new(ALL);

    // WHEN it updates for the first time
    let processes = collect(&mut collector);

    // THEN CPU needs two samples, so every process reports 0
    assert!(!processes.is_empty());
    assert!(processes.iter().all(|p| p.cpu_percent == 0.0));
}

#[test]
fn given_two_updates_when_this_process_burns_cpu_between_them_then_it_reports_cpu() {
    // GIVEN a first sample
    let mut collector = ProcessCollector::new(ALL);
    collect(&mut collector);

    // WHEN this process spins for a while before the second sample
    let started = Instant::now();
    let mut sink = 0u64;
    while started.elapsed() < Duration::from_millis(500) {
        sink = std::hint::black_box(sink.wrapping_add(1));
    }
    let processes = collect(&mut collector);

    // THEN its CPU percent is above zero
    let me = find(&processes, std::process::id()).expect("this process is listed");
    assert!(
        me.cpu_percent > 0.0,
        "cpu_percent {} (spun {sink} times)",
        me.cpu_percent
    );
}

#[test]
fn given_a_watch_on_this_process_when_the_limit_excludes_it_then_it_is_still_reported_under_the_watch_name() {
    // GIVEN this process's reported name
    let mut collector = ProcessCollector::new(ALL);
    let own_name = find(&collect(&mut collector), std::process::id())
        .expect("listed")
        .name
        .clone();

    // WHEN a watch names it and the limit is zero
    collector.set_limit(0);
    collector.set_watches(vec![ProcessWatchConfig {
        name: own_name.clone(),
        expected_count: 1,
        enabled: true,
    }]);
    let processes = collect(&mut collector);

    // THEN this process is reported although it is outside the top N
    let me = find(&processes, std::process::id()).expect("the watched process is included");
    assert_eq!(me.name, own_name);
}

#[test]
fn given_a_disabled_watch_when_the_limit_is_zero_then_nothing_is_reported() {
    // GIVEN a disabled watch on this process
    let mut collector = ProcessCollector::new(0);
    collector.set_watches(vec![ProcessWatchConfig {
        name: "anything".to_string(),
        expected_count: 1,
        enabled: false,
    }]);

    // WHEN it updates with a limit of zero
    let processes = collect(&mut collector);

    // THEN no process is reported
    assert!(processes.is_empty());
}

#[test]
fn given_the_list_is_cleared_when_updated_again_then_stale_entries_do_not_accumulate() {
    // GIVEN a collector that already reported ten processes
    let mut collector = ProcessCollector::new(10);
    let mut metrics = SystemMetrics::default();
    collector.update(&mut metrics).expect("first update");

    // WHEN it updates into the same metrics again with a limit of two
    collector.set_limit(2);
    collector.update(&mut metrics).expect("second update");

    // THEN the old entries are replaced, not appended to
    assert_eq!(metrics.top_processes.len(), 2);
}

#[test]
fn given_a_child_process_when_listed_then_it_is_reported_with_non_zero_memory() {
    // GIVEN a separate child process, whose handle has no special rights unlike this process
    let child = IdleChild::start();

    // WHEN the collector lists all processes, until the child has started up:
    // just after exec it may not have touched a page yet, and Linux batches its
    // RSS counters, so /proc can report 0 RSS for a moment (seen in CI on Arch)
    let mut collector = ProcessCollector::new(ALL);
    let deadline = Instant::now() + Duration::from_secs(5);
    let found = loop {
        let processes = collect(&mut collector);
        let found = find(&processes, child.pid()).expect("the child is listed").clone();
        if (found.memory_rss_bytes > 0 && found.memory_vms_bytes > 0) || Instant::now() >= deadline {
            break found;
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    // THEN the child is reported with non-zero RSS and VMS
    assert!(found.memory_rss_bytes > 0, "RSS stayed 0: {found:?}");
    assert!(found.memory_vms_bytes > 0, "VMS stayed 0: {found:?}");
}

#[cfg(windows)]
#[test]
fn given_the_system_process_when_listed_then_it_is_reported_by_name_even_without_memory_access() {
    // GIVEN the System process (pid 4), which a normal user cannot open with PROCESS_VM_READ
    // WHEN the collector lists all processes
    let processes = collect(&mut ProcessCollector::new(ALL));

    // THEN it is still reported by name
    let system = find(&processes, 4).expect("the System process is listed");
    assert_eq!(system.name, "System");
}

#[cfg(windows)]
#[test]
fn given_a_windows_process_when_listed_then_its_status_is_running() {
    // GIVEN the Windows reader, which has no per-process run state
    // WHEN this process is listed
    let processes = collect(&mut ProcessCollector::new(ALL));

    // THEN the status is the fixed string the C++ agent reports
    assert_eq!(find(&processes, std::process::id()).expect("listed").status, "running");
}

#[cfg(target_os = "linux")]
#[test]
fn given_a_linux_child_when_listed_then_its_comm_and_state_come_from_proc() {
    // GIVEN a sleeping child process
    let child = IdleChild::start();

    // WHEN it is listed until it has settled: a child that has just started
    // is briefly running ("R") or waiting on disk while its program pages in
    // ("D", seen in CI), and only then goes to sleep
    let mut collector = ProcessCollector::new(ALL);
    let deadline = Instant::now() + Duration::from_secs(5);
    let found = loop {
        let processes = collect(&mut collector);
        let found = find(&processes, child.pid()).expect("the child is listed").clone();
        if found.status == "S" || Instant::now() >= deadline {
            break found;
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    // THEN it is reported by its comm, "sleep", with the one-letter state for sleeping
    assert_eq!(found.name, "sleep");
    assert_eq!(found.status, "S", "the child never reached the sleeping state");
}

#[test]
fn given_enabled_and_disabled_watches_when_updated_then_the_snapshot_says_what_it_looked_for() {
    // GIVEN a watch on a process that does not run, a disabled one and one without a name
    let watch = |name: &str, enabled| ProcessWatchConfig {
        name: name.to_string(),
        expected_count: 1,
        enabled,
    };
    let mut collector = ProcessCollector::new(1);
    collector.set_watches(vec![
        watch("no-such-process", true),
        watch("off", false),
        watch("", true),
    ]);
    let mut metrics = SystemMetrics::default();

    // WHEN it updates, and again without any watch
    collector.update(&mut metrics).expect("the process table can be read");
    let looked_for = metrics.watched_processes.clone();
    collector.set_watches(Vec::new());
    collector.update(&mut metrics).expect("the process table can be read");

    // THEN only the enabled watch was looked for, and later none
    assert_eq!(looked_for, ["no-such-process"]);
    assert!(metrics.watched_processes.is_empty());
}
