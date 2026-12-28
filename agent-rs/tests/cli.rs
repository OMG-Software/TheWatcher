//! Behaviour of the command line: what each option asks for and how a bad
//! command line is refused. The help text and messages must match the C++
//! agent, because installers and package scripts call the binary.

use std::ffi::OsString;

use thewatcher::crypto::CurveKeyPair;
use thewatcher_agent::cli::{
    CliError, DEFAULT_SERVICE_NAME, EXIT_USAGE, Invocation, Options, genkey_text, parse_args, usage, version_line,
};

/// `prefix` followed by a code unit that is not valid Unicode on this
/// platform: byte 0xFF on Unix, an unpaired surrogate on Windows.
fn not_unicode(prefix: &str) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let mut bytes = prefix.as_bytes().to_vec();
        bytes.push(0xFF);
        OsString::from_vec(bytes)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let mut wide: Vec<u16> = prefix.encode_utf16().collect();
        wide.push(0xD800);
        OsString::from_wide(&wide)
    }
}

#[test]
fn given_an_argument_that_is_not_unicode_when_parsed_then_it_is_refused_rather_than_changed() {
    // GIVEN a config path with a code unit that is not valid Unicode
    let args = vec![OsString::from("--config"), not_unicode("/etc/thewatcher/agent")];

    // WHEN the arguments are parsed
    let result = parse_args(args);

    // THEN the argument is refused, naming it, instead of being changed into another path
    let Err(CliError::NotUnicode(shown)) = result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert!(shown.starts_with("/etc/thewatcher/agent"), "{shown}");
    assert_eq!(
        CliError::NotUnicode(shown.clone()).message(),
        format!("Argument is not valid Unicode: {shown}")
    );
    assert!(!CliError::NotUnicode(shown).prints_usage());
}

#[test]
fn given_unicode_arguments_when_parsed_then_they_are_kept_as_given() {
    // GIVEN arguments with non-ASCII text
    let args = vec![OsString::from("--config"), OsString::from("/srv/données/agent.conf")];

    // WHEN parsed
    let result = parse_args(args);

    // THEN the path is kept exactly
    let Ok(Invocation::Run(options)) = result else {
        panic!("expected a run, got {result:?}");
    };
    assert_eq!(options.config_path.as_deref(), Some("/srv/données/agent.conf"));
}

#[test]
fn given_help_or_version_before_an_argument_that_is_not_unicode_when_parsed_then_they_still_act() {
    // GIVEN --help, -h and --version, each followed by an argument that is not valid Unicode
    for (option, expected) in [
        ("--help", Invocation::Help),
        ("-h", Invocation::Help),
        ("--version", Invocation::Version),
    ] {
        let args = vec![OsString::from(option), not_unicode("junk")];

        // WHEN parsed
        let result = parse_args(args);

        // THEN they act at once, as they win over every later argument
        assert_eq!(result, Ok(expected), "{option}");
    }
}

#[test]
fn given_an_argument_that_is_not_unicode_before_help_when_parsed_then_it_is_refused() {
    // GIVEN an argument that is not valid Unicode, then --help
    let args = vec![not_unicode("junk"), OsString::from("--help")];

    // WHEN parsed
    let result = parse_args(args);

    // THEN it is refused, as an unknown argument before --help is
    assert!(matches!(result, Err(CliError::NotUnicode(_))), "{result:?}");
}

fn parse(args: &[&str]) -> Result<Invocation, CliError> {
    parse_args(args.iter().copied())
}

fn options(args: &[&str]) -> Options {
    match parse(args) {
        Ok(Invocation::Run(options)) => *options,
        other => panic!("expected options for {args:?}, got {other:?}"),
    }
}

const EXPECTED_USAGE: &str = r#"Usage: TheWatcherAgent [options]
Options:
  --config <path>   Config file path (default: platform-specific)
  --server <addr>   Server ZMQ address (e.g. tcp://host:5555)
  --enrollment <a>  Enrollment ZMQ address
  --server-key <k>  Server CURVE public key (40-char z85)
  --insecure        Allow enrollment replies without a server key pin
                    (data plane runs unencrypted; use only on
                    trusted networks)
  --log-dir <path>  Directory of the log file (default: beside the config)
  --log-level <l>   Log file level: trace, debug, info, notice, warning, error,
                    critical or off (overrides LOG_LEVEL in the config)
  --genkey          Generate a CURVE keypair and print it, then exit
  --init-config     Create the config if it does not exist, then exit. Needs
                    --server-host. An existing config is never changed.
  --server-host <h> With --init-config: host name or IP address of the server
                    (the agent uses ports 5555 and 5556 on it)
  --enrollment-token <t> With --init-config: the enrollment token of the tenant
                    to join (an admin sees it on the dashboard's Agents page)
  --service         Run under Windows Service Control Manager
  --service-name <n> Service name (default: TheWatcherAgent)
  --install-service Install the Windows service and exit
  --uninstall-service Remove the Windows service and exit
  --version         Print the version and exit
  --help            Show this help
"#;

#[test]
fn given_no_arguments_when_parsed_then_the_defaults_apply() {
    // GIVEN no arguments
    // WHEN parsed
    let parsed = options(&[]);
    // THEN nothing is set and the service is named TheWatcherAgent
    assert_eq!(parsed, Options::default());
    assert_eq!(parsed.service_name, DEFAULT_SERVICE_NAME);
    assert_eq!(DEFAULT_SERVICE_NAME, "TheWatcherAgent");
    assert!(!parsed.service && !parsed.install_service && !parsed.uninstall_service && !parsed.init_config);
}

#[test]
fn given_help_flags_when_parsed_then_help_is_requested() {
    // GIVEN --help and -h
    // WHEN parsed
    // THEN both ask for the help text
    assert_eq!(parse(&["--help"]), Ok(Invocation::Help));
    assert_eq!(parse(&["-h"]), Ok(Invocation::Help));
}

#[test]
fn given_the_program_name_when_usage_is_built_then_it_is_the_cpp_help_text() {
    // GIVEN the program name
    // WHEN the usage is built
    // THEN it equals the C++ help text exactly
    assert_eq!(usage("TheWatcherAgent"), EXPECTED_USAGE);
    assert!(usage("/usr/bin/x").starts_with("Usage: /usr/bin/x [options]\nOptions:\n"));
}

#[test]
fn given_version_when_parsed_then_the_version_line_names_the_agent_and_its_version() {
    // GIVEN --version
    // WHEN parsed
    // THEN the version is requested and the line is `TheWatcherAgent <version>`
    assert_eq!(parse(&["--version"]), Ok(Invocation::Version));
    assert_eq!(
        version_line(),
        format!("TheWatcherAgent {}\n", thewatcher::version::VERSION)
    );
}

#[test]
fn given_help_before_an_unknown_argument_when_parsed_then_help_wins() {
    // GIVEN --help followed by an unknown argument
    // WHEN parsed
    // THEN help is requested, as the C++ loop returns at once
    assert_eq!(parse(&["--help", "--bogus"]), Ok(Invocation::Help));
    assert_eq!(parse(&["--version", "--bogus"]), Ok(Invocation::Version));
}

#[test]
fn given_an_unknown_argument_before_help_when_parsed_then_it_is_refused() {
    // GIVEN an unknown argument followed by --help
    // WHEN parsed
    let error = parse(&["--bogus", "--help"]).expect_err("refused");
    // THEN the message names it and the usage follows
    assert_eq!(error, CliError::UnknownArgument("--bogus".to_string()));
    assert_eq!(error.message(), "Unknown argument: --bogus");
    assert!(error.prints_usage());
    assert_eq!(EXIT_USAGE, 1);
}

#[test]
fn given_a_positional_argument_when_parsed_then_it_is_unknown() {
    // GIVEN a bare word
    // WHEN parsed
    // THEN it is refused like any unknown argument
    assert_eq!(
        parse(&["config.conf"]),
        Err(CliError::UnknownArgument("config.conf".to_string()))
    );
}

#[test]
fn given_an_option_without_its_value_when_parsed_then_it_is_reported_as_unknown() {
    // GIVEN each option that takes a value, given last with no value
    let valued = [
        "--server-host",
        "--enrollment-token",
        "--service-name",
        "--log-level",
        "--log-dir",
        "--config",
        "--server",
        "--enrollment",
        "--server-key",
    ];
    for option in valued {
        // WHEN parsed
        // THEN the option itself is the unknown argument (the C++ fall-through)
        assert_eq!(
            parse(&[option]),
            Err(CliError::UnknownArgument(option.to_string())),
            "{option}"
        );
    }
}

#[test]
fn given_every_valued_option_when_parsed_then_each_value_lands_in_its_field() {
    // GIVEN a command line with every valued option
    // WHEN parsed
    let parsed = options(&[
        "--config",
        "/etc/agent.conf",
        "--server",
        "tcp://monitor:5555",
        "--enrollment",
        "tcp://monitor:5556",
        "--server-key",
        "K",
        "--log-level",
        "debug",
        "--log-dir",
        "/var/log/agent",
        "--service-name",
        "Lab",
        "--init-config",
        "--server-host",
        "monitor.example",
        "--enrollment-token",
        "tok",
    ]);
    // THEN each is stored
    assert_eq!(parsed.config_path.as_deref(), Some("/etc/agent.conf"));
    assert_eq!(parsed.server.as_deref(), Some("tcp://monitor:5555"));
    assert_eq!(parsed.enrollment.as_deref(), Some("tcp://monitor:5556"));
    assert_eq!(parsed.server_key.as_deref(), Some("K"));
    assert_eq!(parsed.log_level.as_deref(), Some("debug"));
    assert_eq!(parsed.log_dir.as_deref(), Some("/var/log/agent"));
    assert_eq!(parsed.service_name, "Lab");
    assert!(parsed.init_config);
    assert_eq!(parsed.init_server_host.as_deref(), Some("monitor.example"));
    assert_eq!(parsed.init_enrollment_token.as_deref(), Some("tok"));
}

#[test]
fn given_every_flag_when_parsed_then_each_boolean_is_set() {
    // GIVEN the flags
    // WHEN parsed
    let parsed = options(&["--insecure", "--service", "--install-service", "--uninstall-service"]);
    // THEN each is set
    assert!(parsed.insecure && parsed.service && parsed.install_service && parsed.uninstall_service);
}

#[test]
fn given_an_option_repeated_when_parsed_then_the_last_value_wins() {
    // GIVEN --config twice
    // WHEN parsed
    let parsed = options(&["--config", "a", "--config", "b"]);
    // THEN the later one is used
    assert_eq!(parsed.config_path.as_deref(), Some("b"));
}

#[test]
fn given_an_option_whose_value_looks_like_an_option_when_parsed_then_it_is_taken_as_the_value() {
    // GIVEN --config followed by --insecure
    // WHEN parsed
    let parsed = options(&["--config", "--insecure"]);
    // THEN --insecure is the path and is not a flag, as in the C++ loop
    assert_eq!(parsed.config_path.as_deref(), Some("--insecure"));
    assert!(!parsed.insecure);
}

#[test]
fn given_empty_values_when_parsed_then_they_count_as_not_given() {
    // GIVEN empty values, as a script with an unset variable would pass
    // WHEN parsed
    let parsed = options(&["--config", "", "--server", "", "--log-level", "", "--server-key", ""]);
    // THEN they are unset (the C++ agent tests `.empty()`)
    assert_eq!(parsed.config_path, None);
    assert_eq!(parsed.server, None);
    assert_eq!(parsed.log_level, None);
    assert_eq!(parsed.server_key, None);
}

#[test]
fn given_an_empty_service_name_when_parsed_then_it_replaces_the_default() {
    // GIVEN --service-name with an empty value
    // WHEN parsed
    // THEN the name is empty, not the default (the C++ agent assigns it as is)
    assert_eq!(options(&["--service-name", ""]).service_name, "");
}

#[test]
fn given_genkey_when_parsed_then_it_wins_over_the_checks_that_follow() {
    // GIVEN --genkey with options that would be refused on their own
    // WHEN parsed
    // THEN key generation is requested
    assert_eq!(parse(&["--genkey"]), Ok(Invocation::Genkey));
    assert_eq!(parse(&["--genkey", "--server-host", "h"]), Ok(Invocation::Genkey));
    assert_eq!(parse(&["--init-config", "--genkey"]), Ok(Invocation::Genkey));
}

#[test]
fn given_a_key_pair_when_genkey_text_is_built_then_it_has_the_two_labelled_lines() {
    // GIVEN a key pair
    let keys = CurveKeyPair {
        public_key_z85: "PUBLIC".to_string(),
        secret_key_z85: "SECRET".to_string(),
    };
    // WHEN the output is built
    // THEN it is `public_key: ...` then `secret_key: ...`
    assert_eq!(genkey_text(&keys), "public_key: PUBLIC\nsecret_key: SECRET\n");
}

#[test]
fn given_init_config_with_a_host_when_parsed_then_the_token_is_optional() {
    // GIVEN --init-config with a host, with and without a token
    // WHEN parsed
    let without = options(&["--init-config", "--server-host", "monitor"]);
    let with = options(&["--init-config", "--server-host", "monitor", "--enrollment-token", "t"]);
    // THEN both are accepted
    assert_eq!(without.init_enrollment_token, None);
    assert_eq!(with.init_enrollment_token.as_deref(), Some("t"));
}

#[test]
fn given_init_config_without_a_host_when_parsed_then_it_is_refused() {
    // GIVEN --init-config with no --server-host, or an empty one
    for args in [
        &["--init-config"][..],
        &["--init-config", "--server-host", ""],
        &["--init-config", "--enrollment-token", "t"],
    ] {
        // WHEN parsed
        let error = parse(args).expect_err("refused");
        // THEN the host is demanded, without the usage text
        assert_eq!(error, CliError::InitConfigNeedsServerHost, "{args:?}");
        assert_eq!(error.message(), "--init-config needs --server-host <host>");
        assert!(!error.prints_usage());
    }
}

#[test]
fn given_host_or_token_without_init_config_when_parsed_then_it_is_refused() {
    // GIVEN --server-host or --enrollment-token without --init-config
    for args in [
        &["--server-host", "monitor"][..],
        &["--enrollment-token", "t"],
        &["--install-service", "--server-host", "monitor"],
    ] {
        // WHEN parsed
        let error = parse(args).expect_err("refused");
        // THEN the C++ message is given, without the usage text
        assert_eq!(error, CliError::InitOptionsWithoutInitConfig, "{args:?}");
        assert_eq!(
            error.message(),
            "--server-host and --enrollment-token can only be used with --init-config"
        );
        assert!(!error.prints_usage());
        assert_eq!(error.to_string(), error.message());
    }
}

#[test]
fn given_a_bad_log_level_when_parsed_then_it_is_kept_for_the_caller_to_validate() {
    // GIVEN a log level that is not a level, with --init-config
    // WHEN parsed
    let parsed = options(&["--init-config", "--server-host", "h", "--log-level", "loud"]);
    // THEN parsing accepts it, because C++ validates it after --init-config ran
    assert_eq!(parsed.log_level.as_deref(), Some("loud"));
}

#[test]
fn given_an_install_command_with_overrides_when_parsed_then_all_are_kept_for_the_service_command_line() {
    // GIVEN the options the install command forwards
    // WHEN parsed
    let parsed = options(&[
        "--install-service",
        "--config",
        r"C:\Data\TheWatcher\",
        "--log-level",
        "debug",
        "--server",
        "tcp://m:5555",
        "--enrollment",
        "tcp://m:5556",
        "--server-key",
        "K",
        "--insecure",
    ]);
    // THEN every one is available
    assert!(parsed.install_service && parsed.insecure);
    assert_eq!(parsed.config_path.as_deref(), Some(r"C:\Data\TheWatcher\"));
    assert_eq!(parsed.server_key.as_deref(), Some("K"));
}
