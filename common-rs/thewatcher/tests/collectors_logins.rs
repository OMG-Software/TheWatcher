//! The logins collector: which logind sessions count, the `utmp` records and
//! one live pass on the machine running the tests.

use thewatcher::collectors::Collector;
use thewatcher::collectors::logins::{LoginCollector, UtmpLayout, filetime_to_unix_ms, is_login_session, parse_utmp};
use thewatcher::metrics::{LoginMetrics, LoginSession, SystemMetrics};

const BOOT_TIME: i16 = 2;
const USER_PROCESS: i16 = 7;
const DEAD_PROCESS: i16 = 8;

const LAYOUTS: [UtmpLayout; 2] = [UtmpLayout::Compat32, UtmpLayout::Native64];

struct Record {
    kind: i16,
    pid: i32,
    line: &'static str,
    user: &'static str,
    host: &'static str,
    seconds: i64,
}

fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

/// A `struct utmp` as the C library lays it out for `layout`.
fn encode(layout: UtmpLayout, record: &Record) -> Vec<u8> {
    let mut bytes = vec![0u8; layout.record_size()];
    put(&mut bytes, 0, &record.kind.to_ne_bytes());
    put(&mut bytes, 4, &record.pid.to_ne_bytes());
    put(&mut bytes, 8, record.line.as_bytes());
    put(&mut bytes, 44, record.user.as_bytes());
    put(&mut bytes, 76, record.host.as_bytes());
    match layout {
        UtmpLayout::Compat32 => put(&mut bytes, 340, &(record.seconds as i32).to_ne_bytes()),
        UtmpLayout::Native64 => put(&mut bytes, 344, &record.seconds.to_ne_bytes()),
    }
    bytes
}

fn file(layout: UtmpLayout, records: &[Record]) -> Vec<u8> {
    records.iter().flat_map(|record| encode(layout, record)).collect()
}

fn boot() -> Record {
    Record {
        kind: BOOT_TIME,
        pid: 0,
        line: "~",
        user: "reboot",
        host: "6.1",
        seconds: 1_700_000_000,
    }
}

fn login(pid: i32, user: &'static str, line: &'static str, host: &'static str) -> Record {
    Record {
        kind: USER_PROCESS,
        pid,
        line,
        user,
        host,
        seconds: 1_790_000_000,
    }
}

#[test]
fn given_a_utmp_file_when_parsed_then_only_live_user_logins_are_returned() {
    for layout in LAYOUTS {
        // GIVEN a boot record, a remote and a local login, one whose process died and a finished one
        let bytes = file(
            layout,
            &[
                boot(),
                login(10, "alice", "pts/0", "192.0.2.7"),
                login(11, "bob", "tty2", ":0"),
                login(12, "ghost", "pts/3", ""),
                Record {
                    kind: DEAD_PROCESS,
                    ..login(13, "carol", "pts/4", "")
                },
            ],
        );

        // WHEN it is parsed, with process 12 gone
        let sessions = parse_utmp(&bytes, layout, |pid| pid != 12).expect("a kept utmp file");

        // THEN the two live logins are there, and an X display is not a remote host
        assert_eq!(
            sessions,
            [
                LoginSession {
                    username: "alice".into(),
                    terminal: "pts/0".into(),
                    remote_host: "192.0.2.7".into(),
                    login_time_ms: 1_790_000_000_000,
                },
                LoginSession {
                    username: "bob".into(),
                    terminal: "tty2".into(),
                    remote_host: String::new(),
                    login_time_ms: 1_790_000_000_000,
                },
            ],
            "{layout:?}"
        );
    }
}

#[test]
fn given_a_utmp_file_with_only_a_boot_record_when_parsed_then_no_one_is_logged_in() {
    // GIVEN a file the system keeps, with no login in it
    // WHEN it is parsed
    // THEN the answer is "no one"
    let bytes = file(UtmpLayout::Compat32, &[boot()]);
    assert_eq!(parse_utmp(&bytes, UtmpLayout::Compat32, |_| true), Some(vec![]));
}

#[test]
fn given_a_utmp_file_nothing_writes_to_when_parsed_then_the_answer_is_unknown() {
    // GIVEN an empty file, one with only unused slots and one cut short
    // WHEN each is parsed
    // THEN none of them claims that no one is logged in
    for bytes in [vec![], vec![0u8; 384 * 2], vec![7u8; 100]] {
        assert_eq!(parse_utmp(&bytes, UtmpLayout::Compat32, |_| true), None);
    }
}

#[test]
fn given_a_utmp_file_that_ends_inside_a_record_when_parsed_then_the_answer_is_unknown() {
    for layout in LAYOUTS {
        // GIVEN a boot record and a login that was cut short
        let mut bytes = file(layout, &[boot(), login(10, "alice", "pts/0", "")]);
        bytes.truncate(layout.record_size() + 100);
        // WHEN it is parsed
        // THEN it does not claim that no one is logged in
        assert_eq!(parse_utmp(&bytes, layout, |_| true), None, "{layout:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn given_a_record_of_this_systems_c_library_when_parsed_then_every_field_is_found() {
    // GIVEN a login in the C library's own struct, whose layout glibc and musl do not share
    // SAFETY: utmpx holds only integers and arrays of them, for which zeros are valid.
    let mut record: libc::utmpx = unsafe { std::mem::zeroed() };
    let fill = |field: &mut [libc::c_char], text: &str| {
        for (to, from) in field.iter_mut().zip(text.bytes()) {
            *to = from as libc::c_char;
        }
    };
    record.ut_type = USER_PROCESS;
    record.ut_pid = 10;
    record.ut_tv.tv_sec = 1_700_000_000;
    fill(&mut record.ut_line, "pts/0");
    fill(&mut record.ut_user, "alice");
    fill(&mut record.ut_host, "192.0.2.1");
    assert_eq!(size_of::<libc::utmpx>(), UtmpLayout::HOST.record_size());
    // SAFETY: `record` is live, was zeroed including its padding, and is read as bytes only.
    let bytes = unsafe { std::slice::from_raw_parts((&raw const record).cast::<u8>(), size_of::<libc::utmpx>()) };

    // WHEN it is parsed with the layout of this build
    let sessions = parse_utmp(bytes, UtmpLayout::HOST, |pid| pid == 10);

    // THEN every field is read from where the C library put it
    assert_eq!(
        sessions,
        Some(vec![LoginSession {
            username: "alice".into(),
            terminal: "pts/0".into(),
            remote_host: "192.0.2.1".into(),
            login_time_ms: 1_700_000_000_000,
        }])
    );
}

#[test]
fn given_a_name_that_fills_its_field_when_parsed_then_it_stops_at_the_field() {
    // GIVEN a 32-byte user name, which utmp stores without a NUL
    let bytes = file(
        UtmpLayout::Compat32,
        &[login(1, "abcdefghijklmnopqrstuvwxyz012345", "pts/0", "host")],
    );
    // WHEN it is parsed
    let sessions = parse_utmp(&bytes, UtmpLayout::Compat32, |_| true).expect("a record");
    // THEN the host behind it is not taken for part of the name
    assert_eq!(sessions[0].username, "abcdefghijklmnopqrstuvwxyz012345");
    assert_eq!(sessions[0].remote_host, "host");
}

#[test]
fn given_logind_sessions_when_classified_then_only_people_still_logged_in_count() {
    // GIVEN classes and states logind reports
    // WHEN each is classified
    // THEN users count, active or not, and system, half-open and closing sessions do not
    for (class, state) in [
        ("user", "active"),
        ("user", "online"),
        ("user-early", "active"),
        ("user-light", "online"),
    ] {
        assert!(is_login_session(class, state), "{class} {state}");
    }
    for (class, state) in [
        ("user", "closing"),
        ("user-incomplete", "online"),
        ("greeter", "active"),
        ("lock-screen", "active"),
        ("background", "active"),
        ("manager", "active"),
        ("", ""),
    ] {
        assert!(!is_login_session(class, state), "{class} {state}");
    }
}

#[test]
fn given_windows_file_times_when_converted_then_they_are_unix_milliseconds() {
    // GIVEN the Unix epoch, a second after it, and the 0 of an unknown time
    // WHEN converted
    // THEN they are Unix milliseconds, never a wrapped negative
    assert_eq!(filetime_to_unix_ms(116_444_736_000_000_000), 0);
    assert_eq!(filetime_to_unix_ms(116_444_736_010_000_000), 1000);
    assert_eq!(filetime_to_unix_ms(0), 0);
}

#[test]
fn given_this_machine_when_the_collector_runs_then_sessions_are_named_or_the_answer_is_unknown() {
    // GIVEN a snapshot holding what an earlier pass found
    let mut metrics = SystemMetrics {
        logins: LoginMetrics {
            available: true,
            sessions: vec![LoginSession {
                username: "stale".into(),
                ..LoginSession::default()
            }],
        },
        ..SystemMetrics::default()
    };
    let mut collector = LoginCollector::new();

    // WHEN the collector runs on this machine, which may have no login source (a container)
    collector.update(&mut metrics).expect("update");

    // THEN the old reading is gone, every session has a user, and "unknown" lists no one
    assert_eq!(collector.name(), "logins");
    assert!(
        metrics
            .logins
            .sessions
            .iter()
            .all(|s| !s.username.is_empty() && s.username != "stale")
    );
    assert!(metrics.logins.available || metrics.logins.sessions.is_empty());
    println!("{:?}", metrics.logins);
}
