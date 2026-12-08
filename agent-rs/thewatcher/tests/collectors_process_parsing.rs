//! Parsers for the Linux `/proc/<pid>` files. They are plain text parsers
//! compiled on every platform so they are tested here on Windows too.

use thewatcher::collectors::process::{parse_proc_stat, parse_status_uid};

/// A real `/proc/<pid>/stat` line: comm, then fields 3..=52.
const STAT_LINE: &str = "1234 (sshd) S 1 1234 1234 0 -1 4194560 1500 0 3 0 70 30 0 0 20 0 4 0 987654 12345678 2048 \
                         18446744073709551615 1 1 0 0 0 0 0 4096 65536 0 0 0 17 2 0 0 0 0 0 0 0 0 0 0 0 0 0";

#[test]
fn given_a_stat_line_when_parsed_then_name_state_cpu_threads_and_memory_are_read() {
    // GIVEN a /proc/<pid>/stat line
    // WHEN it is parsed
    let stat = parse_proc_stat(STAT_LINE).expect("a well-formed line parses");

    // THEN the fields come from the documented positions
    assert_eq!(stat.name, "sshd");
    assert_eq!(stat.state, 'S');
    assert_eq!(stat.cpu_ticks, 100, "utime 70 + stime 30");
    assert_eq!(stat.num_threads, 4);
    assert_eq!(stat.vsize_bytes, 12_345_678);
    assert_eq!(stat.rss_pages, 2048);
    assert_eq!(stat.start_ticks, 987_654, "starttime, field 22");
}

#[test]
fn given_a_comm_with_spaces_and_parentheses_when_parsed_then_the_name_spans_to_the_last_paren() {
    // GIVEN a comm that contains spaces and a closing parenthesis
    let line = STAT_LINE.replace("(sshd)", "(a b) c)");

    // WHEN it is parsed
    let stat = parse_proc_stat(&line).expect("parses");

    // THEN the name runs to the last ")" and the later fields are unaffected
    assert_eq!(stat.name, "a b) c");
    assert_eq!(stat.state, 'S');
    assert_eq!(stat.cpu_ticks, 100);
}

#[test]
fn given_a_truncated_or_malformed_line_when_parsed_then_it_is_rejected() {
    // GIVEN lines with no comm, a short field list, and a non-numeric field
    // WHEN parsed
    // THEN none parses
    assert!(parse_proc_stat("").is_none());
    assert!(parse_proc_stat("1234 sshd S 1").is_none());
    assert!(parse_proc_stat("1234 (sshd) S 1 1234").is_none());
    assert!(parse_proc_stat(&STAT_LINE.replace(" 70 30 ", " x 30 ")).is_none());
    assert!(parse_proc_stat(&STAT_LINE.replace(" 987654 ", " soon ")).is_none());
}

#[test]
fn given_a_status_file_when_the_uid_is_read_then_the_real_uid_is_returned() {
    // GIVEN a /proc/<pid>/status with real, effective, saved and filesystem uids
    let status = "Name:\tsshd\nState:\tS (sleeping)\nUid:\t1000\t0\t0\t1000\nGid:\t1000\t1000\t1000\t1000\n";

    // WHEN the uid is read
    // THEN it is the first number on the Uid line
    assert_eq!(parse_status_uid(status), Some(1000));
}

#[test]
fn given_a_status_file_without_a_uid_line_when_the_uid_is_read_then_none_is_returned() {
    // GIVEN status text with no Uid line, a bare Uid key and an unparsable value
    // WHEN the uid is read
    // THEN there is none
    assert_eq!(parse_status_uid("Name:\tsshd\n"), None);
    assert_eq!(parse_status_uid("Uid:\n"), None);
    assert_eq!(parse_status_uid("Uid:\tnobody\n"), None);
}
