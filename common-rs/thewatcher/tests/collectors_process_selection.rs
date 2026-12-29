//! Pure helpers of the process collector: names, watch matching, CPU percent
//! and the choice of which processes are reported (issues #95 and #137).

use std::time::{Duration, Instant};

use thewatcher::collector_config::ProcessWatchConfig;
use thewatcher::collectors::process::{
    CpuSample, ProcRecord, argv0_basename, cpu_percent_of_one_core, cpu_percent_since, executable_basename,
    open_process_should_retry_limited, process_matches_watch, select_reported_processes, watches_looked_for,
};

fn proc(pid: u32, name: &str, cpu: f64, exe_name: &str) -> ProcRecord {
    ProcRecord {
        pid,
        name: name.to_string(),
        exe_name: exe_name.to_string(),
        cpu_percent: cpu,
        ..ProcRecord::default()
    }
}

fn watch(name: &str, enabled: bool) -> ProcessWatchConfig {
    ProcessWatchConfig {
        name: name.to_string(),
        expected_count: 1,
        enabled,
    }
}

fn pids(records: &[ProcRecord]) -> Vec<u32> {
    records.iter().map(|p| p.pid).collect()
}

fn five_processes() -> Vec<ProcRecord> {
    vec![
        proc(1, "a", 5.0, ""),
        proc(2, "b", 50.0, ""),
        proc(3, "c", 30.0, ""),
        proc(4, "d", 1.0, ""),
        proc(5, "e", 0.0, ""),
    ]
}

// ── Executable names ─────────────────────────────────────────────────────────

#[test]
fn given_executable_paths_when_the_basename_is_taken_then_either_separator_works() {
    // GIVEN paths from /proc/<pid>/exe and argv[0]
    // WHEN the basename is extracted
    // THEN the last component comes back
    assert_eq!(
        executable_basename("/usr/lib/systemd/systemd-journald"),
        "systemd-journald"
    );
    assert_eq!(executable_basename("C:\\Windows\\System32\\svchost.exe"), "svchost.exe");
    assert_eq!(executable_basename("plain"), "plain");
    assert_eq!(executable_basename(""), "");
}

#[test]
fn given_a_deleted_binary_when_the_basename_is_taken_then_the_kernel_suffix_is_removed() {
    // GIVEN the " (deleted)" suffix Linux adds to /proc/<pid>/exe
    // WHEN the basename is extracted
    // THEN the suffix is gone
    assert_eq!(executable_basename("/usr/sbin/nginx (deleted)"), "nginx");
}

#[test]
fn given_a_nul_separated_cmdline_when_argv0_is_taken_then_only_the_first_argument_counts() {
    // GIVEN a /proc/<pid>/cmdline with arguments
    let cmdline = b"/usr/lib/systemd/systemd-journald\0--flag\0";

    // WHEN argv[0]'s basename is taken
    // THEN it is the executable name; an empty cmdline gives an empty name
    assert_eq!(argv0_basename(cmdline), "systemd-journald");
    assert_eq!(argv0_basename(b""), "");
}

// ── Watch matching ───────────────────────────────────────────────────────────

#[test]
fn given_a_truncated_comm_when_the_executable_name_is_known_then_a_long_watch_matches() {
    // GIVEN a watch for systemd-journald and a process whose comm is cut to 15 characters
    // WHEN the executable basename is known
    // THEN the watch matches
    assert!(process_matches_watch(
        "systemd-journald",
        "systemd-journal",
        "systemd-journald",
        false
    ));
}

#[test]
fn given_a_truncated_comm_when_the_executable_name_is_unknown_then_a_long_watch_does_not_match() {
    // GIVEN the same watch and process but no executable name
    // WHEN matched
    // THEN the truncated name does not match the longer watch
    assert!(!process_matches_watch("systemd-journald", "systemd-journal", "", false));
}

#[test]
fn given_a_watch_equal_to_comm_when_matched_then_no_executable_name_is_needed() {
    // GIVEN a watch whose name equals comm
    // WHEN matched
    // THEN it matches, and a different executable name does not rescue a different comm
    assert!(process_matches_watch("sshd", "sshd", "", false));
    assert!(!process_matches_watch("sshd", "ssh", "ssh", false));
}

#[test]
fn given_names_differing_in_case_when_matched_then_only_case_insensitive_matching_accepts_them() {
    // GIVEN names that differ only in case
    // WHEN matched case sensitively and case insensitively (Windows)
    // THEN only the case insensitive match succeeds
    assert!(!process_matches_watch("Notepad.exe", "notepad.exe", "", false));
    assert!(process_matches_watch("Notepad.exe", "notepad.exe", "", true));
}

#[test]
fn given_an_empty_watch_name_when_matched_then_it_never_matches() {
    // GIVEN an empty watch name
    // WHEN matched against an empty process name
    // THEN it does not match
    assert!(!process_matches_watch("", "", "", false));
}

// ── CPU percent ──────────────────────────────────────────────────────────────

#[test]
fn given_two_busy_cores_for_one_second_when_cpu_percent_is_computed_then_it_is_200() {
    // GIVEN 200 ticks used in one second at 100 ticks per second
    // WHEN the percent of one core is computed
    // THEN it is 200
    assert_eq!(cpu_percent_of_one_core(200, 1.0, 100.0), 200.0);
}

#[test]
fn given_half_a_core_for_two_seconds_in_100ns_ticks_when_cpu_percent_is_computed_then_it_is_50() {
    // GIVEN 10,000,000 ticks of 100 ns over two seconds
    // WHEN the percent of one core is computed
    // THEN it is 50
    assert_eq!(cpu_percent_of_one_core(10_000_000, 2.0, 10_000_000.0), 50.0);
}

#[test]
fn given_a_zero_interval_or_tick_rate_when_cpu_percent_is_computed_then_it_is_zero() {
    // GIVEN a zero interval, then a zero tick rate
    // WHEN the percent is computed
    // THEN it is 0 rather than a division by zero
    assert_eq!(cpu_percent_of_one_core(100, 0.0, 100.0), 0.0);
    assert_eq!(cpu_percent_of_one_core(100, 1.0, 0.0), 0.0);
}

// ── CPU percent between two updates ──────────────────────────────────────────

/// A process that started at `start_time` and had used `cpu_ticks` at `taken_at`.
fn sample(start_time: u64, cpu_ticks: u64, taken_at: Instant) -> CpuSample {
    CpuSample {
        start_time,
        cpu_ticks,
        taken_at,
    }
}

#[test]
fn given_no_earlier_sample_of_a_pid_when_cpu_percent_is_computed_then_it_is_zero() {
    // GIVEN a process seen for the first time
    let now = Instant::now();

    // WHEN its CPU percent is computed
    // THEN it is 0: CPU percent needs two samples
    assert_eq!(cpu_percent_since(None, &sample(500, 900, now), 100.0), 0.0);
}

#[test]
fn given_two_samples_of_the_same_process_when_cpu_percent_is_computed_then_it_is_the_share_of_one_core() {
    // GIVEN two samples of one process a second apart, 50 ticks apart at 100 ticks per second
    let earlier = Instant::now();
    let previous = sample(500, 100, earlier);
    let current = sample(500, 150, earlier + Duration::from_secs(1));

    // WHEN its CPU percent is computed
    // THEN it is half a core
    assert_eq!(cpu_percent_since(Some(&previous), &current, 100.0), 50.0);
}

#[test]
fn given_a_pid_reused_by_a_later_process_when_cpu_percent_is_computed_then_it_is_zero() {
    // GIVEN an earlier sample of the pid from a process that has since exited,
    // and a new process with the same pid that started later and used more CPU
    let earlier = Instant::now();
    let previous = sample(500, 100, earlier);
    let current = sample(700, 400, earlier + Duration::from_secs(1));

    // WHEN the new process's CPU percent is computed
    // THEN it is 0, as for any process seen for the first time, not the
    // difference between two unrelated processes
    assert_eq!(cpu_percent_since(Some(&previous), &current, 100.0), 0.0);
}

#[test]
fn given_cpu_time_that_went_backwards_when_cpu_percent_is_computed_then_it_is_zero() {
    // GIVEN two samples of one process where the later one used less CPU
    let earlier = Instant::now();
    let previous = sample(500, 400, earlier);
    let current = sample(500, 100, earlier + Duration::from_secs(1));

    // WHEN its CPU percent is computed
    // THEN it is 0 rather than an underflow
    assert_eq!(cpu_percent_since(Some(&previous), &current, 100.0), 0.0);
}

// ── Which processes are reported ─────────────────────────────────────────────

#[test]
fn given_five_processes_and_a_limit_of_two_when_selected_then_the_busiest_two_come_first() {
    // GIVEN five processes and no watches
    // WHEN the top two are selected
    let out = select_reported_processes(five_processes(), 2, &[], false);

    // THEN the two busiest are reported, busiest first
    assert_eq!(pids(&out), [2, 3]);
}

#[test]
fn given_a_watch_on_an_idle_process_outside_the_top_n_when_selected_then_it_is_added_once() {
    // GIVEN a watch naming an idle process outside the top two
    // WHEN selected
    let out = select_reported_processes(five_processes(), 2, &[watch("e", true)], false);

    // THEN the watched process is added after the top two
    assert_eq!(pids(&out), [2, 3, 5]);
}

#[test]
fn given_a_watch_on_a_process_already_in_the_top_n_when_selected_then_it_is_not_duplicated() {
    // GIVEN a watch naming a process already in the top two
    // WHEN selected
    let out = select_reported_processes(five_processes(), 2, &[watch("b", true)], false);

    // THEN it appears once
    assert_eq!(pids(&out), [2, 3]);
}

#[test]
fn given_a_disabled_or_unnamed_watch_when_selected_then_it_adds_nothing() {
    // GIVEN a disabled watch and a watch with an empty name
    // WHEN selected
    let out = select_reported_processes(five_processes(), 2, &[watch("e", false), watch("", true)], false);

    // THEN only the top two are reported
    assert_eq!(pids(&out), [2, 3]);
}

#[test]
fn given_a_limit_of_zero_or_less_when_selected_then_only_watched_processes_are_reported() {
    // GIVEN limits of zero and below
    // WHEN selected without and with a watch
    // THEN no top processes are reported, only the watched one
    assert!(select_reported_processes(five_processes(), 0, &[], false).is_empty());
    assert!(select_reported_processes(five_processes(), -3, &[], false).is_empty());
    assert_eq!(
        pids(&select_reported_processes(
            five_processes(),
            0,
            &[watch("d", true)],
            false
        )),
        [4]
    );
}

#[test]
fn given_a_limit_above_the_process_count_when_selected_then_every_process_is_reported() {
    // GIVEN a limit of 100 for five processes
    // WHEN selected
    // THEN all five are reported
    assert_eq!(select_reported_processes(five_processes(), 100, &[], false).len(), 5);
}

#[test]
fn given_equal_cpu_when_selected_then_the_order_of_discovery_is_kept() {
    // GIVEN three processes with the same CPU
    let all = vec![proc(7, "x", 0.0, ""), proc(3, "y", 0.0, ""), proc(9, "z", 0.0, "")];

    // WHEN the top two are selected
    let out = select_reported_processes(all, 2, &[], false);

    // THEN the sort is stable: the first two discovered are kept
    assert_eq!(pids(&out), [7, 3]);
}

#[test]
fn given_a_truncated_comm_when_a_long_watch_selects_it_then_it_is_reported_under_the_watch_name() {
    // GIVEN a process with a cut comm and a full executable name, and a busier process
    let all = vec![
        proc(10, "systemd-journal", 0.0, "systemd-journald"),
        proc(11, "busy", 90.0, ""),
    ];

    // WHEN a long watch name is configured and the limit excludes the process
    let out = select_reported_processes(all, 1, &[watch("systemd-journald", true)], false);

    // THEN it is reported under the watch name so the dashboard can count it
    assert_eq!(pids(&out), [11, 10]);
    assert_eq!(out[1].name, "systemd-journald");
}

#[test]
fn given_two_watches_matching_one_process_when_selected_then_the_first_watch_names_it() {
    // GIVEN a process matching two watches (by comm and by executable name)
    let all = vec![proc(10, "systemd-journal", 0.0, "systemd-journald")];

    // WHEN selected
    let out = select_reported_processes(
        all,
        0,
        &[watch("systemd-journal", true), watch("systemd-journald", true)],
        false,
    );

    // THEN the first watch wins
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, "systemd-journal");
}

#[test]
fn given_a_windows_name_differing_only_in_case_when_matching_ignores_case_then_the_watch_name_is_reported() {
    // GIVEN a process name in a different case from the watch
    let all = vec![proc(20, "NOTEPAD.EXE", 0.0, "")];

    // WHEN matching is case insensitive
    let out = select_reported_processes(all, 0, &[watch("notepad.exe", true)], true);

    // THEN it is reported under the configured watch name
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, "notepad.exe");
}

// ── Windows open fallback ────────────────────────────────────────────────────

#[test]
fn given_open_process_errors_when_deciding_the_fallback_then_only_access_denied_retries() {
    // GIVEN the Windows error codes OpenProcess can return
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    // WHEN asked whether to reopen with limited access
    // THEN only access denied does
    assert!(open_process_should_retry_limited(ERROR_ACCESS_DENIED));
    assert!(!open_process_should_retry_limited(ERROR_INVALID_PARAMETER));
    assert!(!open_process_should_retry_limited(0));
}

#[test]
fn given_a_process_list_that_came_back_empty_when_the_watches_are_named_then_none_was_looked_for() {
    // GIVEN an enabled watch, a disabled one and one without a name
    let watches = [watch("nginx", true), watch("off", false), watch("", true)];

    // WHEN processes were listed, and when none was, which no running system has
    // THEN only the enabled watch counts, and only in the first case
    assert_eq!(watches_looked_for(1, &watches), ["nginx"]);
    assert!(watches_looked_for(0, &watches).is_empty());
}
