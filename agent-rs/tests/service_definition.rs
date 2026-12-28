//! Behaviour of the Windows service definition and command-line quoting.
//! Pure data: nothing here touches the Service Control Manager.

use thewatcher_agent::cli::{Invocation, Options, parse_args};
use thewatcher_agent::service_definition::{
    DESCRIPTION, DISPLAY_NAME, ServiceDefinition, StartType, build_service_command_line, quote_windows_argument,
    service_definition,
};

const EXE: &str = r"C:\Program Files\TheWatcher\agent\TheWatcherAgent.exe";

/// Reference parser for the `CommandLineToArgvW` / MSVC CRT rules (2008+),
/// used to prove that a quoted command line splits back into its values.
fn split_windows_command_line(line: &str) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut args = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut arg = String::new();
        let mut in_quotes = false;
        while i < chars.len() && (in_quotes || (chars[i] != ' ' && chars[i] != '\t')) {
            let mut backslashes = 0;
            while i < chars.len() && chars[i] == '\\' {
                backslashes += 1;
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                arg.push_str(&"\\".repeat(backslashes / 2));
                if backslashes % 2 == 1 {
                    arg.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
                i += 1;
            } else {
                arg.push_str(&"\\".repeat(backslashes));
                if i < chars.len() {
                    arg.push(chars[i]);
                    i += 1;
                }
            }
        }
        args.push(arg);
    }
    args
}

fn options(args: &[&str]) -> Options {
    match parse_args(args.iter().copied()) {
        Ok(Invocation::Run(options)) => *options,
        other => panic!("expected options, got {other:?}"),
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

#[test]
fn given_argument_values_when_quoted_then_they_match_the_documented_quoting_and_round_trip() {
    // GIVEN argument values and the quoted form Windows expects (issue #161)
    let table = [
        ("", r#""""#),
        ("plain", r#""plain""#),
        ("two words", r#""two words""#),
        (r"C:\Data\TheWatcher", r#""C:\Data\TheWatcher""#),
        (r"C:\Data\TheWatcher\", r#""C:\Data\TheWatcher\\""#),
        (r"C:\Data\\", r#""C:\Data\\\\""#),
        (r#"say "hi""#, r#""say \"hi\"""#),
        (r#"a\"b"#, r#""a\\\"b""#),
        (r#"a\\"b"#, r#""a\\\\\"b""#),
        (r#"""#, r#""\"""#),
        (r"\", r#""\\""#),
        (r"\\server\share dir\", r#""\\server\share dir\\""#),
    ];
    for (value, expected) in table {
        // WHEN the value is quoted
        let quoted = quote_windows_argument(value);
        // THEN it matches, and parsing it returns the original value
        assert_eq!(quoted, expected, "{value}");
        assert_eq!(split_windows_command_line(&quoted), vec![value.to_string()], "{value}");
    }
}

#[test]
fn given_a_config_path_with_a_trailing_backslash_when_the_command_line_is_built_then_no_argument_is_swallowed() {
    // GIVEN arguments including a config path with a trailing backslash
    let args = [EXE, "--service", "--config", r"C:\Data\TheWatcher\", "--insecure"];
    // WHEN the command line is built
    let line = build_service_command_line(&args);
    // THEN splitting it returns the same arguments, so --insecure is not swallowed
    assert_eq!(split_windows_command_line(&line), strings(&args));
}

#[test]
fn given_no_arguments_when_the_command_line_is_built_then_it_is_empty() {
    // GIVEN no arguments
    // WHEN built
    // THEN the line is empty
    assert!(build_service_command_line::<&str>(&[]).is_empty());
}

#[test]
fn given_forwarded_options_when_the_command_line_is_built_then_each_is_its_own_quoted_argument() {
    // GIVEN the arguments an installer builds when --log-level is given
    let args = [
        "agent.exe",
        "--service",
        "--service-name",
        "Svc",
        "--log-level",
        "debug",
    ];
    // WHEN built
    // THEN every argument is quoted, as the C++ agent writes it
    assert_eq!(
        build_service_command_line(&args),
        r#""agent.exe" "--service" "--service-name" "Svc" "--log-level" "debug""#
    );
}

#[test]
fn given_only_install_service_when_the_definition_is_built_then_every_field_is_the_cpp_default() {
    // GIVEN `--install-service` alone
    let parsed = options(&["--install-service"]);
    // WHEN the definition is built
    let definition = service_definition(&parsed, EXE);
    // THEN it is the C++ service: name, display name, description, auto start,
    // LocalSystem, the executable and `--service --service-name <name>`
    assert_eq!(
        definition,
        ServiceDefinition {
            name: "TheWatcherAgent".to_string(),
            display_name: "TheWatcher Agent".to_string(),
            description: "TheWatcher monitoring agent".to_string(),
            start_type: StartType::Automatic,
            account: None,
            executable_path: EXE.to_string(),
            arguments: strings(&["--service", "--service-name", "TheWatcherAgent"]),
        }
    );
    assert_eq!(DISPLAY_NAME, "TheWatcher Agent");
    assert_eq!(DESCRIPTION, "TheWatcher monitoring agent");
}

#[test]
fn given_a_service_name_when_the_definition_is_built_then_it_names_the_service_and_its_argument() {
    // GIVEN --service-name
    let parsed = options(&["--install-service", "--service-name", "TheWatcherAgentLab"]);
    // WHEN the definition is built
    let definition = service_definition(&parsed, EXE);
    // THEN the service and the argument carry the name; the display name is unchanged
    assert_eq!(definition.name, "TheWatcherAgentLab");
    assert_eq!(
        definition.arguments,
        strings(&["--service", "--service-name", "TheWatcherAgentLab"])
    );
    assert_eq!(definition.display_name, "TheWatcher Agent");
}

#[test]
fn given_every_forwardable_option_when_the_definition_is_built_then_they_follow_in_the_cpp_order() {
    // GIVEN every option the install command forwards, given in a different order
    let parsed = options(&[
        "--insecure",
        "--log-dir",
        r"D:\Logs",
        "--server-key",
        "KEY",
        "--install-service",
        "--enrollment",
        "tcp://m:5556",
        "--server",
        "tcp://m:5555",
        "--log-level",
        "debug",
        "--config",
        r"C:\Data\TheWatcher\",
    ]);
    // WHEN the definition is built
    let definition = service_definition(&parsed, EXE);
    // THEN the arguments are --service, the name, config, log level, log
    // directory, server, enrollment, server key and --insecure
    assert_eq!(
        definition.arguments,
        strings(&[
            "--service",
            "--service-name",
            "TheWatcherAgent",
            "--config",
            r"C:\Data\TheWatcher\",
            "--log-level",
            "debug",
            "--log-dir",
            r"D:\Logs",
            "--server",
            "tcp://m:5555",
            "--enrollment",
            "tcp://m:5556",
            "--server-key",
            "KEY",
            "--insecure",
        ])
    );
}

#[test]
fn given_a_definition_when_its_command_line_is_split_then_the_executable_and_arguments_come_back() {
    // GIVEN a definition with a config path that needs quoting
    let parsed = options(&["--install-service", "--config", r"C:\Program Data\TheWatcher\"]);
    let definition = service_definition(&parsed, EXE);
    // WHEN its command line is split the way Windows splits it
    let split = split_windows_command_line(&definition.command_line());
    // THEN the executable is first and every argument is intact
    let mut expected = vec![EXE.to_string()];
    expected.extend(definition.arguments.clone());
    assert_eq!(split, expected);
    assert!(
        definition
            .command_line()
            .starts_with(r#""C:\Program Files\TheWatcher\agent\TheWatcherAgent.exe" "--service""#)
    );
}
