//! Behaviour of the static host information (port of the `get_*` helpers in `agent/enrollment.cpp`).

use thewatcher::sysinfo;

#[test]
fn given_an_os_release_file_when_pretty_name_is_parsed_then_the_quotes_are_stripped() {
    // GIVEN /etc/os-release text
    let text = "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\n";

    // WHEN the pretty name is parsed
    // THEN it is returned without the surrounding quotes
    assert_eq!(
        sysinfo::parse_os_release_pretty_name(text).as_deref(),
        Some("Ubuntu 24.04.1 LTS")
    );
}

#[test]
fn given_an_unquoted_pretty_name_when_parsed_then_it_is_returned_as_is() {
    assert_eq!(
        sysinfo::parse_os_release_pretty_name("PRETTY_NAME=Arch Linux\n").as_deref(),
        Some("Arch Linux")
    );
}

#[test]
fn given_an_os_release_without_a_pretty_name_when_parsed_then_nothing_is_returned() {
    // GIVEN no PRETTY_NAME line (a look-alike key must not match)
    // WHEN / THEN the caller falls back to "Linux"
    assert_eq!(
        sysinfo::parse_os_release_pretty_name("NAME=\"X\"\nXPRETTY_NAME=\"no\"\n"),
        None
    );
    assert_eq!(sysinfo::parse_os_release_pretty_name(""), None);
}

#[test]
fn given_proc_uptime_text_when_parsed_then_the_first_number_is_the_uptime_in_seconds() {
    // GIVEN /proc/uptime text
    // WHEN / THEN the first field is the uptime
    assert_eq!(sysinfo::parse_uptime_seconds("12345.67 9876.54\n"), 12345.67);
}

#[test]
fn given_unreadable_uptime_text_when_parsed_then_it_is_zero() {
    assert_eq!(sysinfo::parse_uptime_seconds(""), 0.0);
    assert_eq!(sysinfo::parse_uptime_seconds("soon"), 0.0);
}

#[test]
fn given_the_host_when_static_info_is_read_then_every_field_is_populated() {
    // GIVEN the host the tests run on
    // WHEN the static information is read
    // THEN hostname, OS name and version are non-empty and uptime is positive
    assert!(!sysinfo::hostname().is_empty());
    assert!(!sysinfo::os_name().is_empty());
    assert!(!sysinfo::os_version().is_empty());
    assert!(sysinfo::uptime_seconds() > 0.0);
}

#[test]
fn given_the_host_when_the_platform_is_read_then_it_is_the_string_the_cpp_agent_reports() {
    // GIVEN a Linux or Windows host
    // WHEN the platform string is read
    // THEN it matches the C++ agent's value
    #[cfg(target_os = "linux")]
    assert_eq!(sysinfo::platform_string(), "linux");
    #[cfg(windows)]
    {
        assert_eq!(sysinfo::platform_string(), "windows");
        assert_eq!(sysinfo::os_name(), "Windows");
        assert_eq!(sysinfo::os_version(), "Windows NT");
    }
}

#[test]
fn given_a_running_host_when_uptime_is_read_twice_then_it_does_not_go_backwards() {
    // GIVEN two readings in sequence
    let first = sysinfo::uptime_seconds();
    let second = sysinfo::uptime_seconds();

    // THEN uptime is monotonic
    assert!(second >= first);
}
