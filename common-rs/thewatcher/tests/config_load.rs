//! Loading `TheWatcherAgent.conf` (port of `agent_tests/config_test.cpp`).

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use thewatcher::config::{AgentConfig, ConfigError};
use thewatcher::crypto;
use thewatcher::log_settings::LogLevel;

const PUBLIC_KEY: &str = "1234567890123456789012345678901234567890";
const SECRET_KEY: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN";

/// The identity lines every fixture carries, so loading does not rewrite the file.
fn identity() -> String {
    format!("AGENT_ID=agent-conf\nAGENT_PUBLIC_KEY={PUBLIC_KEY}\nAGENT_SECRET_KEY={SECRET_KEY}\n")
}

fn write_config(dir: &TempDir, name: &str, text: &str) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, text).expect("write fixture");
    path
}

fn load(path: &Path) -> Result<AgentConfig, ConfigError> {
    AgentConfig::load_or_create(path)
}

fn invalid_message(result: Result<AgentConfig, ConfigError>) -> String {
    match result {
        Err(ConfigError::Invalid(message)) => message,
        other => panic!("expected ConfigError::Invalid, got {other:?}"),
    }
}

// ---- first run ----------------------------------------------------------

#[test]
fn given_no_config_file_when_loaded_then_a_uuid_identity_and_key_pair_are_created_and_saved() {
    // GIVEN a path that does not exist
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("TheWatcherAgent.conf");

    // WHEN load_or_create runs
    let cfg = load(&path).expect("load");

    // THEN the agent id is a UUID, the keys are 40-character Z85, and the file exists
    let id = cfg.agent_id.as_bytes();
    assert_eq!(id.len(), 36);
    assert!([8, 13, 18, 23].iter().all(|&i| id[i] == b'-'));
    assert_eq!(id[14], b'4', "version 4");
    assert!(matches!(id[19], b'8' | b'9' | b'a' | b'b'), "variant 2");
    assert!(
        cfg.agent_id
            .chars()
            .all(|c| c == '-' || c.is_ascii_digit() || ('a'..='f').contains(&c))
    );
    assert_eq!(cfg.agent_public_key.len(), 40);
    assert_eq!(cfg.agent_secret_key.len(), 40);
    assert!(path.is_file());
    assert_eq!(cfg.config_path, path.to_string_lossy());
}

#[test]
fn given_a_path_in_missing_directories_when_loaded_then_the_directories_are_created() {
    // GIVEN a config path several levels below a directory that does not exist
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("a").join("b").join("TheWatcherAgent.conf");

    // WHEN load_or_create runs
    load(&path).expect("load");

    // THEN the file exists
    assert!(path.is_file());
}

#[test]
fn given_two_new_configs_when_created_then_their_identities_differ() {
    // GIVEN two clean directories
    let dir = TempDir::new().expect("tempdir");

    // WHEN a config is created in each
    let first = load(&dir.path().join("one.conf")).expect("load");
    let second = load(&dir.path().join("two.conf")).expect("load");

    // THEN agent ids and keys are not shared
    assert_ne!(first.agent_id, second.agent_id);
    assert_ne!(first.agent_public_key, second.agent_public_key);
    assert_ne!(first.agent_secret_key, second.agent_secret_key);
}

#[test]
fn given_a_new_config_when_loaded_then_the_defaults_apply() {
    // GIVEN no file
    let dir = TempDir::new().expect("tempdir");

    // WHEN created
    let cfg = load(&dir.path().join("c.conf")).expect("load");

    // THEN endpoints and intervals are the defaults
    assert_eq!(cfg.server_address, "tcp://127.0.0.1:5555");
    assert_eq!(cfg.enrollment_address, "tcp://127.0.0.1:5556");
    assert_eq!(
        (cfg.collection_interval, cfg.heartbeat_interval, cfg.process_limit),
        (30, 5, 25)
    );
    assert!(!cfg.allow_insecure && !cfg.allow_insecure_cli);
    assert!(cfg.server_public_key.is_empty() && cfg.enrollment_token.is_empty());
}

#[test]
fn given_a_config_created_on_first_run_when_loaded_again_then_identity_and_keys_are_unchanged() {
    // GIVEN a config created on first run
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("TheWatcherAgent.conf");
    let first = load(&path).expect("load");

    // WHEN it is loaded again
    let second = load(&path).expect("load");

    // THEN nothing was regenerated
    assert_eq!(second.agent_id, first.agent_id);
    assert_eq!(second.agent_public_key, first.agent_public_key);
    assert_eq!(second.agent_secret_key, first.agent_secret_key);
}

#[test]
fn given_a_config_without_identity_fields_when_loaded_then_missing_ones_are_generated_and_saved() {
    // GIVEN a file with an agent id but no keys
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(&dir, "c.conf", "AGENT_ID=keep-me\nCOLLECTION_INTERVAL=45\n");

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN the id is kept, the keys are generated, and a reload sees the same values
    assert_eq!(cfg.agent_id, "keep-me");
    assert_eq!(cfg.agent_public_key.len(), 40);
    assert_eq!(cfg.agent_secret_key.len(), 40);
    let reloaded = load(&path).expect("reload");
    assert_eq!(reloaded.agent_id, "keep-me");
    assert_eq!(reloaded.agent_public_key, cfg.agent_public_key);
    assert_eq!(reloaded.agent_secret_key, cfg.agent_secret_key);
    assert_eq!(reloaded.collection_interval, 45);
}

/// True when `public_z85` is the public key of `secret_z85`.
fn is_key_pair(public_z85: &str, secret_z85: &str) -> bool {
    let secret = crypto::z85_decode(secret_z85).expect("the secret key is Z85");
    crypto::z85_encode(&crypto::public_key_for_secret(&secret)) == public_z85
}

#[test]
fn given_a_config_without_keys_when_loaded_then_the_generated_keys_are_one_pair() {
    // GIVEN a file with an agent id but no keys
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(&dir, "c.conf", "AGENT_ID=keep-me\n");

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN the public key belongs to the secret key
    assert!(is_key_pair(&cfg.agent_public_key, &cfg.agent_secret_key));
}

#[test]
fn given_a_secret_key_without_its_public_key_when_loaded_then_the_public_key_is_derived_from_it_and_saved() {
    // GIVEN a file with an agent id and a secret key, but no public key
    let pair = crypto::generate_curve_keypair().expect("a key pair");
    let dir = TempDir::new().expect("tempdir");
    let text = format!("AGENT_ID=keep-me\nAGENT_SECRET_KEY={}\n", pair.secret_key_z85);
    let path = write_config(&dir, "c.conf", &text);

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN the secret key is kept and the public key is its own, also after a reload
    assert_eq!(cfg.agent_secret_key, pair.secret_key_z85);
    assert_eq!(cfg.agent_public_key, pair.public_key_z85);
    let reloaded = load(&path).expect("reload");
    assert_eq!(reloaded.agent_public_key, pair.public_key_z85);
    assert_eq!(reloaded.agent_secret_key, pair.secret_key_z85);
}

#[test]
fn given_a_public_key_without_its_secret_key_when_loaded_then_both_are_replaced_by_a_new_pair() {
    // GIVEN a file with an agent id and a public key, but no secret key
    let old = crypto::generate_curve_keypair().expect("a key pair");
    let dir = TempDir::new().expect("tempdir");
    let text = format!("AGENT_ID=keep-me\nAGENT_PUBLIC_KEY={}\n", old.public_key_z85);
    let path = write_config(&dir, "c.conf", &text);

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN a public key without its secret is useless, so a whole new pair replaces it
    assert_ne!(cfg.agent_public_key, old.public_key_z85);
    assert!(is_key_pair(&cfg.agent_public_key, &cfg.agent_secret_key));
    let reloaded = load(&path).expect("reload");
    assert_eq!(reloaded.agent_public_key, cfg.agent_public_key);
    assert_eq!(reloaded.agent_secret_key, cfg.agent_secret_key);
    assert_eq!(reloaded.agent_id, "keep-me");
}

#[test]
fn given_a_secret_key_that_is_not_z85_and_no_public_key_when_loaded_then_it_is_rejected() {
    // GIVEN a secret key no public key can be derived from
    let dir = TempDir::new().expect("tempdir");
    let text = "AGENT_ID=keep-me\nAGENT_SECRET_KEY=not-a-key\n";
    let path = write_config(&dir, "c.conf", text);

    // WHEN loaded
    let message = invalid_message(load(&path));

    // THEN loading fails naming the key, and the file is left as it was
    assert!(message.contains("AGENT_SECRET_KEY"), "{message}");
    assert_eq!(fs::read_to_string(&path).expect("read"), text);
}

#[test]
fn given_a_config_with_a_full_identity_when_loaded_then_the_file_is_not_rewritten() {
    // GIVEN a complete identity in a hand-written file
    let dir = TempDir::new().expect("tempdir");
    let text = format!("# hand written\nTHEWATCHER_SERVER=monitor.local\n{}", identity());
    let path = write_config(&dir, "c.conf", &text);

    // WHEN loaded
    load(&path).expect("load");

    // THEN the file is byte for byte what the operator wrote
    assert_eq!(fs::read_to_string(&path).expect("read"), text);
}

// ---- THEWATCHER_SERVER ----------------------------------------------------

#[test]
fn given_a_server_host_when_loaded_then_both_endpoints_use_it() {
    // GIVEN THEWATCHER_SERVER with a host
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(
        &dir,
        "c.conf",
        &format!("THEWATCHER_SERVER=monitor.local\n{}", identity()),
    );

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN data uses 5555 and enrollment 5556
    assert_eq!(cfg.server_address, "tcp://monitor.local:5555");
    assert_eq!(cfg.enrollment_address, "tcp://monitor.local:5556");
}

#[test]
fn given_server_values_in_every_accepted_form_when_loaded_then_the_host_is_extracted() {
    let cases = [
        ("monitor.local", "monitor.local"),
        ("monitor.local:9999", "monitor.local"),
        ("tcp://monitor.local", "monitor.local"),
        ("tcp://monitor.local:9999", "monitor.local"),
        ("  monitor.local  ", "monitor.local"),
        ("192.0.2.10:5555", "192.0.2.10"),
        ("[2001:db8::1]", "[2001:db8::1]"),
        ("[2001:db8::1]:5555", "[2001:db8::1]"),
        ("tcp://[::1]", "[::1]"),
        ("tcp://[::1]:7", "[::1]"),
        // A value that names no host means this machine.
        ("", "127.0.0.1"),
        (":5555", "127.0.0.1"),
        ("tcp://", "127.0.0.1"),
        ("tcp://:5555", "127.0.0.1"),
    ];
    for (value, host) in cases {
        // GIVEN THEWATCHER_SERVER=<value>
        let dir = TempDir::new().expect("tempdir");
        let path = write_config(&dir, "c.conf", &format!("THEWATCHER_SERVER={value}\n{}", identity()));

        // WHEN loaded
        let cfg = load(&path).unwrap_or_else(|e| panic!("{value:?}: {e}"));

        // THEN the endpoints use the host and the agent's own ports
        assert_eq!(cfg.server_address, format!("tcp://{host}:5555"), "{value:?}");
        assert_eq!(cfg.enrollment_address, format!("tcp://{host}:5556"), "{value:?}");
    }
}

#[test]
fn given_an_unbracketed_ipv6_server_when_loaded_then_it_fails_naming_ipv6() {
    // GIVEN THEWATCHER_SERVER=2001:db8::1 (issue #98)
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(
        &dir,
        "c.conf",
        &format!("THEWATCHER_SERVER=2001:db8::1\n{}", identity()),
    );

    // WHEN loaded
    let message = invalid_message(load(&path));

    // THEN loading fails instead of silently dropping the last hextet
    assert!(message.contains("IPv6"), "{message}");
    assert!(message.contains("2001:db8::1"), "{message}");
}

#[test]
fn given_malformed_bracketed_servers_when_loaded_then_each_is_rejected() {
    for value in ["[::1]x:5555", "[::1", "[]", "[::1]:", "[::1]:55a", "[::1]/x"] {
        // GIVEN a malformed bracketed address
        let dir = TempDir::new().expect("tempdir");
        let path = write_config(&dir, "c.conf", &format!("THEWATCHER_SERVER={value}\n{}", identity()));

        // WHEN loaded
        let result = load(&path);

        // THEN it is an invalid-value error
        assert!(matches!(result, Err(ConfigError::Invalid(_))), "{value:?}: {result:?}");
    }
}

#[test]
fn given_explicit_endpoints_when_loaded_then_they_override_the_derived_ones_in_any_order() {
    // GIVEN SERVER_ADDRESS and ENROLLMENT_ADDRESS written before THEWATCHER_SERVER
    let dir = TempDir::new().expect("tempdir");
    let text = format!(
        "SERVER_ADDRESS=tcp://data.example:1111\nENROLLMENT_ADDRESS=tcp://enroll.example:2222\n\
         THEWATCHER_SERVER=monitor.local\n{}",
        identity()
    );
    let path = write_config(&dir, "c.conf", &text);

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN the explicit endpoints win
    assert_eq!(cfg.server_address, "tcp://data.example:1111");
    assert_eq!(cfg.enrollment_address, "tcp://enroll.example:2222");
}

// ---- parsing rules ---------------------------------------------------------

#[test]
fn given_comments_blanks_unknown_keys_and_lines_without_equals_when_loaded_then_they_are_ignored() {
    // GIVEN a file with noise around one real setting
    let dir = TempDir::new().expect("tempdir");
    let text = format!(
        "# a comment\n\n   \n   # an indented comment\nNOT A SETTING\nFUTURE_KEY=whatever\n\
         #COLLECTION_INTERVAL=99\nPROCESS_LIMIT=40\n{}",
        identity()
    );
    let path = write_config(&dir, "c.conf", &text);

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN only the real setting applies
    assert_eq!(cfg.process_limit, 40);
    assert_eq!(cfg.collection_interval, 30);
}

#[test]
fn given_whitespace_around_keys_and_values_when_loaded_then_it_is_trimmed() {
    // GIVEN padded KEY = VALUE lines with tabs
    let dir = TempDir::new().expect("tempdir");
    let text = format!(
        "  COLLECTION_INTERVAL \t=\t 15 \t\nHEARTBEAT_INTERVAL=  9\n{}",
        identity()
    );
    let path = write_config(&dir, "c.conf", &text);

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN the values apply
    assert_eq!((cfg.collection_interval, cfg.heartbeat_interval), (15, 9));
}

#[test]
fn given_crlf_line_endings_when_loaded_then_values_carry_no_carriage_return() {
    // GIVEN a file written by a Windows editor
    let dir = TempDir::new().expect("tempdir");
    let text = "AGENT_ID=agent-crlf\r\nAGENT_PUBLIC_KEY=pub\r\nAGENT_SECRET_KEY=sec\r\nPROCESS_LIMIT=12\r\n";
    let path = write_config(&dir, "c.conf", text);

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN values are clean
    assert_eq!(cfg.agent_id, "agent-crlf");
    assert_eq!(cfg.agent_secret_key, "sec");
    assert_eq!(cfg.process_limit, 12);
}

#[test]
fn given_a_value_containing_equals_when_loaded_then_only_the_first_equals_splits() {
    // GIVEN a token that contains '='
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(&dir, "c.conf", &format!("ENROLLMENT_TOKEN=a=b==\n{}", identity()));

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN the whole remainder is the value
    assert_eq!(cfg.enrollment_token, "a=b==");
}

#[test]
fn given_a_duplicate_key_when_loaded_then_the_last_one_wins() {
    // GIVEN COLLECTION_INTERVAL twice
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(
        &dir,
        "c.conf",
        &format!("COLLECTION_INTERVAL=10\nCOLLECTION_INTERVAL=20\n{}", identity()),
    );

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN the later line applies
    assert_eq!(cfg.collection_interval, 20);
}

#[test]
fn given_keys_in_another_case_when_loaded_then_they_are_not_recognised() {
    // GIVEN lowercase keys
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(&dir, "c.conf", &format!("collection_interval=99\n{}", identity()));

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN they are unknown keys
    assert_eq!(cfg.collection_interval, 30);
}

#[test]
fn given_empty_values_when_loaded_then_string_keys_become_empty_and_numeric_keys_fail() {
    // GIVEN empty string values
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(
        &dir,
        "c.conf",
        &format!("SERVER_ADDRESS=\nSERVER_PUBLIC_KEY=\nENROLLMENT_TOKEN=\n{}", identity()),
    );

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN the strings are empty (the key is present, so the default is replaced)
    assert_eq!(cfg.server_address, "");
    assert!(cfg.server_public_key.is_empty() && cfg.enrollment_token.is_empty());

    // GIVEN an empty numeric value
    let numeric = write_config(&dir, "n.conf", &format!("COLLECTION_INTERVAL=\n{}", identity()));

    // WHEN loaded THEN it is not an integer
    assert_eq!(
        invalid_message(load(&numeric)),
        "COLLECTION_INTERVAL must be an integer"
    );
}

#[test]
fn given_a_full_file_when_loaded_then_every_key_is_read() {
    // GIVEN every recognised key
    let dir = TempDir::new().expect("tempdir");
    let text = format!(
        "SERVER_ADDRESS=tcp://s:1\nENROLLMENT_ADDRESS=tcp://e:2\nSERVER_PUBLIC_KEY=spk\n\
         SERVER_PUBLIC_KEY_FINGERPRINT=fp\nENROLLMENT_TOKEN=tok\nCOLLECTION_INTERVAL=11\n\
         HEARTBEAT_INTERVAL=12\nPROCESS_LIMIT=13\nLOG_LEVEL=debug\nLOG_MAX_SIZE_MB=3\nLOG_MAX_FILES=4\n{}",
        identity()
    );
    let path = write_config(&dir, "c.conf", &text);

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN each field holds its value
    assert_eq!(cfg.server_address, "tcp://s:1");
    assert_eq!(cfg.enrollment_address, "tcp://e:2");
    assert_eq!(cfg.server_public_key, "spk");
    assert_eq!(cfg.server_public_key_fingerprint, "fp");
    assert_eq!(cfg.enrollment_token, "tok");
    assert_eq!(cfg.agent_id, "agent-conf");
    assert_eq!(cfg.agent_public_key, PUBLIC_KEY);
    assert_eq!(cfg.agent_secret_key, SECRET_KEY);
    assert_eq!(
        (cfg.collection_interval, cfg.heartbeat_interval, cfg.process_limit),
        (11, 12, 13)
    );
    assert_eq!(cfg.log.level, LogLevel::Debug);
    assert_eq!((cfg.log.max_size_mib, cfg.log.max_files), (3, 4));
}

// ---- ALLOW_INSECURE --------------------------------------------------------

#[test]
fn given_allow_insecure_values_when_loaded_then_only_1_true_and_yes_enable_it() {
    for (value, expected) in [
        ("1", true),
        ("true", true),
        ("yes", true),
        ("0", false),
        ("false", false),
        ("no", false),
        ("TRUE", false),
        ("Yes", false),
        ("on", false),
        ("", false),
    ] {
        // GIVEN ALLOW_INSECURE=<value>
        let dir = TempDir::new().expect("tempdir");
        let path = write_config(&dir, "c.conf", &format!("ALLOW_INSECURE={value}\n{}", identity()));

        // WHEN loaded
        let cfg = load(&path).expect("load");

        // THEN the flag follows the SEC-08 rule, and the CLI flag is never set from the file
        assert_eq!(cfg.allow_insecure, expected, "{value:?}");
        assert!(!cfg.allow_insecure_cli);
    }
}

// ---- numeric validation (issue #88) -------------------------------------------

#[test]
fn given_non_integer_numbers_when_loaded_then_the_error_names_the_key() {
    for key in ["COLLECTION_INTERVAL", "HEARTBEAT_INTERVAL", "PROCESS_LIMIT"] {
        for value in ["abc", "1.5", "5s", "+5", "0x10", "-"] {
            // GIVEN a malformed number
            let dir = TempDir::new().expect("tempdir");
            let path = write_config(&dir, "c.conf", &format!("{key}={value}\n{}", identity()));

            // WHEN loaded THEN the message names the key
            assert_eq!(
                invalid_message(load(&path)),
                format!("{key} must be an integer"),
                "{key}={value}"
            );
        }
    }
}

#[test]
fn given_numbers_outside_their_range_when_loaded_then_the_error_states_the_range() {
    let cases = [
        (
            "COLLECTION_INTERVAL",
            "0",
            "COLLECTION_INTERVAL must be between 1 and 3600",
        ),
        (
            "COLLECTION_INTERVAL",
            "3601",
            "COLLECTION_INTERVAL must be between 1 and 3600",
        ),
        ("HEARTBEAT_INTERVAL", "0", "HEARTBEAT_INTERVAL must be between 1 and 60"),
        (
            "HEARTBEAT_INTERVAL",
            "61",
            "HEARTBEAT_INTERVAL must be between 1 and 60",
        ),
        ("PROCESS_LIMIT", "-1", "PROCESS_LIMIT must be between 1 and 1000"),
        ("PROCESS_LIMIT", "1001", "PROCESS_LIMIT must be between 1 and 1000"),
        (
            "PROCESS_LIMIT",
            "99999999999999999999",
            "PROCESS_LIMIT must be between 1 and 1000",
        ),
    ];
    for (key, value, message) in cases {
        // GIVEN an out-of-range value
        let dir = TempDir::new().expect("tempdir");
        let path = write_config(&dir, "c.conf", &format!("{key}={value}\n{}", identity()));

        // WHEN loaded THEN the range message is returned
        assert_eq!(invalid_message(load(&path)), message, "{key}={value}");
    }
}

#[test]
fn given_numbers_at_the_range_edges_when_loaded_then_they_are_accepted() {
    // GIVEN the lowest and highest valid values
    let dir = TempDir::new().expect("tempdir");
    let low = write_config(
        &dir,
        "low.conf",
        &format!(
            "COLLECTION_INTERVAL=1\nHEARTBEAT_INTERVAL=1\nPROCESS_LIMIT=1\n{}",
            identity()
        ),
    );
    let high = write_config(
        &dir,
        "high.conf",
        &format!(
            "COLLECTION_INTERVAL=3600\nHEARTBEAT_INTERVAL=60\nPROCESS_LIMIT=1000\n{}",
            identity()
        ),
    );

    // WHEN loaded THEN both load
    let low = load(&low).expect("low");
    let high = load(&high).expect("high");
    assert_eq!(
        (low.collection_interval, low.heartbeat_interval, low.process_limit),
        (1, 1, 1)
    );
    assert_eq!(
        (high.collection_interval, high.heartbeat_interval, high.process_limit),
        (3600, 60, 1000)
    );
}

// ---- LOG_* (issue #99) -------------------------------------------------------

#[test]
fn given_no_log_keys_when_loaded_then_logging_defaults_to_info_10_mib_and_5_files() {
    // GIVEN a config with no LOG_* keys
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(&dir, "c.conf", "COLLECTION_INTERVAL=30\n");

    // WHEN loaded
    let cfg = load(&path).expect("load");

    // THEN the log defaults apply
    assert_eq!(cfg.log.level, LogLevel::Info);
    assert_eq!(cfg.log.max_size_mib, 10);
    assert_eq!(cfg.log.max_files, 5);
}

#[test]
fn given_all_log_keys_when_loaded_saved_and_loaded_again_then_the_values_survive() {
    // GIVEN a config that sets all LOG_* keys
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(
        &dir,
        "c.conf",
        "LOG_LEVEL=warning\nLOG_MAX_SIZE_MB=0\nLOG_MAX_FILES=1\n",
    );

    // WHEN loaded, saved and loaded again
    let cfg = load(&path).expect("load");
    cfg.save(&path).expect("save");
    let reloaded = load(&path).expect("reload");

    // THEN the values are read and survive the round trip
    for c in [&cfg, &reloaded] {
        assert_eq!(c.log.level, LogLevel::Warning);
        assert_eq!(c.log.max_size_mib, 0);
        assert_eq!(c.log.max_files, 1);
    }
}

#[test]
fn given_invalid_log_values_when_loaded_then_loading_fails_with_an_invalid_value_error() {
    for text in [
        "LOG_MAX_FILES=lots",
        "LOG_MAX_FILES=1001",
        "LOG_MAX_SIZE_MB=-1",
        "LOG_LEVEL=loud",
    ] {
        // GIVEN an invalid LOG_* value
        let dir = TempDir::new().expect("tempdir");
        let path = write_config(&dir, "c.conf", &format!("{text}\n"));

        // WHEN loaded
        let result = load(&path);

        // THEN it is a clear error, and the file was not rewritten
        assert!(matches!(result, Err(ConfigError::Invalid(_))), "{text}: {result:?}");
        assert_eq!(fs::read_to_string(&path).expect("read"), format!("{text}\n"));
    }
}

// ---- size limits -----------------------------------------------------------

#[test]
fn given_a_line_above_8_kib_when_loaded_then_it_is_rejected_before_settings_apply() {
    // GIVEN an existing file with a 9 KiB line
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(&dir, "c.conf", &format!("{}\n", "A".repeat(9 * 1024)));

    // WHEN loaded
    let error = load(&path).expect_err("must fail");

    // THEN the line is called too long
    assert!(matches!(error, ConfigError::Io(_)));
    assert!(error.to_string().contains("Config line is too long"), "{error}");
}

#[test]
fn given_lines_at_and_just_above_8_kib_when_loaded_then_only_the_longer_one_is_rejected() {
    // GIVEN a comment line of exactly 8192 bytes
    let dir = TempDir::new().expect("tempdir");
    let exact = format!("#{}\n{}", "A".repeat(8191), identity());
    let path = write_config(&dir, "exact.conf", &exact);

    // WHEN loaded THEN it is accepted
    load(&path).expect("8192 bytes is allowed");

    // GIVEN one of 8193 bytes
    let over = format!("#{}\n{}", "A".repeat(8192), identity());
    let path = write_config(&dir, "over.conf", &over);

    // WHEN loaded THEN it is not
    assert!(load(&path).is_err());
}

#[test]
fn given_a_file_above_1_mib_when_loaded_then_it_is_rejected() {
    // GIVEN a file of 1 MiB + 1 byte
    let dir = TempDir::new().expect("tempdir");
    let path = write_config(&dir, "c.conf", &"A".repeat(1024 * 1024 + 1));

    // WHEN loaded
    let error = load(&path).expect_err("must fail");

    // THEN it is called too large
    assert!(matches!(error, ConfigError::Io(_)));
    assert!(error.to_string().contains("Config file is too large"), "{error}");
}

#[test]
fn given_a_file_that_is_not_utf8_when_loaded_then_it_is_refused_naming_the_file() {
    // GIVEN a config whose LOG_FILE holds a Latin-1 byte (0xE9, "é")
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("c.conf");
    fs::write(&path, b"LOG_FILE=/var/log/caf\xe9/agent.log\n").expect("write fixture");

    // WHEN loaded
    let error = load(&path).expect_err("must fail");

    // THEN it is refused, naming the file, rather than read with the byte
    // replaced: the replaced path would be a different file
    assert!(matches!(error, ConfigError::Invalid(_)), "{error:?}");
    assert!(error.to_string().contains("is not valid UTF-8"), "{error}");
    assert!(error.to_string().contains(&path.display().to_string()), "{error}");
}

#[test]
fn given_a_file_of_exactly_1_mib_when_loaded_then_it_is_accepted() {
    // GIVEN 1024 comment lines of 1024 bytes each
    let dir = TempDir::new().expect("tempdir");
    let line = format!("#{}\n", "A".repeat(1022));
    let mut text = line.repeat(1023);
    text.push_str(&format!("#{}\n", "B".repeat(1022 - identity().len())));
    text.push_str(&identity());
    assert_eq!(text.len(), 1024 * 1024);
    let path = write_config(&dir, "c.conf", &text);

    // WHEN loaded THEN the limit is inclusive
    load(&path).expect("exactly 1 MiB is allowed");
}

#[test]
fn given_a_path_that_is_a_directory_when_loaded_then_loading_fails() {
    // GIVEN a directory where the config should be
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("TheWatcherAgent.conf");
    fs::create_dir(&path).expect("mkdir");

    // WHEN loaded THEN it is an error rather than a silent overwrite
    assert!(load(&path).is_err());
    assert!(path.is_dir());
}

// ---- default path ------------------------------------------------------------

#[test]
fn given_the_platform_when_the_default_path_is_asked_then_the_file_is_the_agent_conf() {
    // GIVEN the platform default
    let path = AgentConfig::default_path();

    // THEN the file name is TheWatcherAgent.conf, in a thewatcher directory
    assert_eq!(path.file_name().expect("file name"), "TheWatcherAgent.conf");
    let folder = path.parent().and_then(Path::file_name).expect("folder");
    assert!(folder.eq_ignore_ascii_case("thewatcher"), "{folder:?}");
}
