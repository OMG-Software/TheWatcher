//! `TheWatcherServer.conf` loading, saving and the installer entry point
//! (port of `server_tests/config_test.cpp`).

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use support::captured_log::CapturedLog;
use tempfile::TempDir;
use thewatcher::log_settings::LogLevel;
use thewatcher_server::config::{ConfigError, ServerConfig, existing_path_or_legacy, lexically_normal};

fn scratch() -> TempDir {
    tempfile::tempdir().expect("a temporary directory")
}

/// Writes a config file made of the given lines and returns its path.
fn write_config(dir: &Path, lines: &[&str]) -> PathBuf {
    let path = dir.join("server.conf");
    let mut text = String::new();
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    fs::write(&path, text).expect("write the config");
    path
}

/// The message of the error loading `path` gives, or "" if it loads.
fn load_error(path: &Path) -> String {
    match ServerConfig::load_or_create(path) {
        Ok(_) => String::new(),
        Err(error) => error.to_string(),
    }
}

fn load(path: &Path) -> ServerConfig {
    ServerConfig::load_or_create(path).expect("the config loads")
}

#[test]
fn given_the_platform_default_path_when_read_then_the_extension_is_conf_not_json() {
    // GIVEN the platform default server config path
    let path = ServerConfig::default_path().expect("a default path");

    // THEN the file name is TheWatcherServer.conf, not .json
    assert_eq!(path.extension().and_then(|e| e.to_str()), Some("conf"));
    assert_eq!(path.file_name().and_then(|n| n.to_str()), Some("TheWatcherServer.conf"));
}

#[test]
fn given_a_clean_directory_when_the_config_is_created_then_the_db_path_is_absolute_beside_the_config() {
    // GIVEN a config path in a clean directory
    let dir = scratch();
    let path = dir.path().join("server.conf");

    // WHEN the server config is created
    let cfg = load(&path);

    // THEN the db_path is absolute and points under the config directory
    assert!(Path::new(&cfg.db_path).is_absolute());
    assert_eq!(PathBuf::from(&cfg.db_path), dir.path().join("thewatcher.db"));
}

#[test]
fn given_a_clean_directory_when_the_config_is_created_then_a_curve_key_pair_is_generated_and_persisted() {
    // GIVEN a config path in a clean directory
    let dir = scratch();
    let path = dir.path().join("server.conf");

    // WHEN the server config is created
    let cfg = load(&path);

    // THEN a CURVE key pair is generated and persisted
    assert_eq!(cfg.server_public_key.len(), 40);
    assert_eq!(cfg.server_secret_key.len(), 40);
    let reloaded = load(&path);
    assert_eq!(reloaded.server_public_key, cfg.server_public_key);
    assert_eq!(reloaded.server_secret_key, cfg.server_secret_key);
}

#[test]
fn given_a_clean_directory_when_the_config_is_created_then_the_file_is_key_value_not_json() {
    // GIVEN a config path in a clean directory
    let dir = scratch();
    let path = dir.path().join("server.conf");

    // WHEN the server config is created
    load(&path);

    // THEN the persisted file is KEY=VALUE format, not JSON
    let content = fs::read_to_string(&path).expect("read the config");
    assert!(!content.is_empty());
    // The first non-whitespace character must not be '{' (a JSON object). '{' elsewhere
    // is fine: z85-encoded CURVE keys may contain it.
    assert_ne!(content.trim_start().chars().next(), Some('{'));
    assert!(content.contains("DB_PATH="));
    assert!(content.contains("SERVER_PUBLIC_KEY="));
}

#[test]
fn given_a_relative_db_path_when_the_config_is_loaded_then_it_resolves_beside_the_config_file() {
    // GIVEN an existing KEY=VALUE config with a relative SQLite database path
    let dir = scratch();
    let path = write_config(
        dir.path(),
        &[
            "BIND_ADDRESS=tcp://*:5555",
            "ENROLLMENT_ADDRESS=tcp://*:5556",
            "API_HOST=127.0.0.1",
            "API_PORT=8080",
            "DB_PATH=custom.db",
            "DB_TYPE=sqlite",
            "OFFLINE_AFTER_SECONDS=60",
        ],
    );

    // WHEN the server config is loaded
    let cfg = load(&path);

    // THEN the runtime database path is resolved relative to the config directory
    assert!(Path::new(&cfg.db_path).is_absolute());
    assert_eq!(PathBuf::from(&cfg.db_path), dir.path().join("custom.db"));
}

#[test]
fn given_an_absolute_db_path_when_the_config_is_loaded_then_it_is_unchanged() {
    // GIVEN an existing KEY=VALUE config with an absolute SQLite database path
    let dir = scratch();
    let db_path = dir.path().join("absolute.db");
    let db_line = format!("DB_PATH={}", db_path.display());
    let path = write_config(
        dir.path(),
        &[
            "BIND_ADDRESS=tcp://*:5555",
            "ENROLLMENT_ADDRESS=tcp://*:5556",
            "API_HOST=127.0.0.1",
            "API_PORT=8080",
            &db_line,
            "DB_TYPE=sqlite",
            "OFFLINE_AFTER_SECONDS=60",
        ],
    );

    // WHEN the server config is loaded
    let cfg = load(&path);

    // THEN the runtime database path is unchanged
    assert_eq!(PathBuf::from(&cfg.db_path), db_path);
}

#[test]
fn given_a_config_with_dot_dot_in_the_db_path_when_loaded_then_the_path_is_normalised() {
    // GIVEN a relative DB_PATH that climbs out of a subdirectory and back
    let dir = scratch();
    let path = write_config(dir.path(), &["DB_PATH=sub/../data/./x.db"]);

    // WHEN the server config is loaded
    let cfg = load(&path);

    // THEN the runtime database path is the lexically normal form beside the config
    assert_eq!(PathBuf::from(&cfg.db_path), dir.path().join("data").join("x.db"));
}

#[test]
fn given_a_postgres_config_when_loaded_then_the_dsn_is_kept_and_db_path_is_not_resolved() {
    // GIVEN a postgres config with a DSN and a relative DB_PATH
    let dir = scratch();
    let path = write_config(
        dir.path(),
        &[
            "DB_TYPE=postgres",
            "POSTGRES_DSN=host=db dbname=tw",
            "DB_PATH=custom.db",
        ],
    );

    // WHEN the server config is loaded
    let cfg = load(&path);

    // THEN only sqlite paths are resolved
    assert_eq!(cfg.postgres_dsn, "host=db dbname=tw");
    assert_eq!(cfg.db_path, "custom.db");
}

#[test]
fn given_a_config_overriding_two_keys_when_loaded_then_overrides_win_and_the_rest_keep_defaults() {
    // GIVEN a KEY=VALUE config that overrides API_PORT and OFFLINE_AFTER_SECONDS only
    let dir = scratch();
    let path = dir.path().join("server.conf");
    fs::write(
        &path,
        "# A comment line that should be ignored\nAPI_PORT=9090\nOFFLINE_AFTER_SECONDS=120\n",
    )
    .expect("write");

    // WHEN the server config is loaded
    let cfg = load(&path);

    // THEN overridden values take effect
    assert_eq!(cfg.api_port, 9090);
    assert_eq!(cfg.offline_after_seconds, 120);
    // AND missing keys keep their default values
    assert_eq!(cfg.bind_address, "tcp://*:5555");
    assert_eq!(cfg.enrollment_address, "tcp://*:5556");
    assert_eq!(cfg.api_host, "0.0.0.0");
    assert_eq!(cfg.db_type, "sqlite");
}

#[test]
fn given_a_saved_config_when_reloaded_then_every_persisted_value_matches() {
    // GIVEN a populated ServerConfig saved to disk
    let dir = scratch();
    let path = dir.path().join("server.conf");
    let mut original = load(&path);
    original.bind_address = "tcp://*:6000".to_string();
    original.enrollment_address = "tcp://*:6001".to_string();
    original.api_host = "10.0.0.5".to_string();
    original.api_port = 7777;
    original.db_type = "sqlite".to_string();
    original.offline_after_seconds = 90;
    original.save(&path).expect("save");

    // WHEN the config is reloaded
    let reloaded = load(&path);

    // THEN every persisted value matches
    assert_eq!(reloaded.bind_address, original.bind_address);
    assert_eq!(reloaded.enrollment_address, original.enrollment_address);
    assert_eq!(reloaded.api_host, original.api_host);
    assert_eq!(reloaded.api_port, original.api_port);
    assert_eq!(reloaded.db_type, original.db_type);
    assert_eq!(reloaded.offline_after_seconds, original.offline_after_seconds);
    assert_eq!(reloaded.server_public_key, original.server_public_key);
    assert_eq!(reloaded.server_secret_key, original.server_secret_key);
}

#[test]
fn given_a_config_with_every_setting_when_saved_then_the_keys_are_written_in_the_c_plus_plus_order() {
    // GIVEN a config with trusted proxies
    let cfg = ServerConfig {
        trusted_proxies: vec!["10.0.0.1".to_string()],
        ..ServerConfig::default()
    };
    let dir = scratch();
    let path = dir.path().join("server.conf");

    // WHEN it is saved
    cfg.save(&path).expect("save");

    // THEN the file is exactly what the C++ server writes
    let expected = "BIND_ADDRESS=tcp://*:5555\n\
                    ENROLLMENT_ADDRESS=tcp://*:5556\n\
                    API_HOST=0.0.0.0\n\
                    API_PORT=8080\n\
                    DB_PATH=thewatcher.db\n\
                    DB_TYPE=sqlite\n\
                    POSTGRES_DSN=\n\
                    OFFLINE_AFTER_SECONDS=60\n\
                    LOG_LEVEL=info\n\
                    LOG_MAX_SIZE_MB=10\n\
                    LOG_MAX_FILES=5\n\
                    SERVER_PUBLIC_KEY=\n\
                    SERVER_SECRET_KEY=\n\
                    TRUSTED_PROXIES=10.0.0.1\n";
    assert_eq!(fs::read_to_string(&path).expect("read"), expected);
}

#[test]
fn given_no_trusted_proxies_key_when_loaded_then_no_proxies_are_trusted() {
    // GIVEN a config with no TRUSTED_PROXIES key
    let dir = scratch();
    let path = write_config(dir.path(), &["API_PORT=8080"]);

    // THEN no proxies are trusted
    assert!(load(&path).trusted_proxies.is_empty());
}

#[test]
fn given_trusted_proxies_with_spaces_and_empty_entries_when_loaded_then_entries_are_trimmed_and_empty_ones_skipped() {
    // GIVEN a config whose TRUSTED_PROXIES has spaces and empty entries
    let dir = scratch();
    let path = dir.path().join("server.conf");
    fs::write(&path, "TRUSTED_PROXIES= 192.0.2.1 ,, 198.51.100.5,\t,::1 ,\n").expect("write");

    // WHEN the config is loaded
    let cfg = load(&path);

    // THEN entries are trimmed and empty ones skipped
    assert_eq!(cfg.trusted_proxies, ["192.0.2.1", "198.51.100.5", "::1"]);
}

#[test]
fn given_trusted_proxies_when_saved_and_reloaded_then_the_list_is_preserved_in_order() {
    // GIVEN a ServerConfig with trusted proxies saved to disk
    let dir = scratch();
    let path = dir.path().join("server.conf");
    let mut original = load(&path);
    original.trusted_proxies = vec!["127.0.0.1".to_string(), "203.0.113.3".to_string()];
    original.save(&path).expect("save");

    // WHEN the config is reloaded
    let reloaded = load(&path);

    // THEN the proxy list is preserved in order
    assert_eq!(reloaded.trusted_proxies, original.trusted_proxies);
    assert!(
        fs::read_to_string(&path)
            .expect("read")
            .contains("TRUSTED_PROXIES=127.0.0.1,203.0.113.3\n")
    );
}

#[test]
fn given_trusted_proxies_when_cleared_and_saved_then_the_key_is_omitted_and_reload_yields_an_empty_list() {
    // GIVEN a saved config with trusted proxies
    let dir = scratch();
    let path = dir.path().join("server.conf");
    let mut original = load(&path);
    original.trusted_proxies = vec!["127.0.0.1".to_string()];
    original.save(&path).expect("save");

    // WHEN the list is cleared and saved again
    original.trusted_proxies.clear();
    original.save(&path).expect("save");

    // THEN the key is omitted and reload yields an empty list
    assert!(!fs::read_to_string(&path).expect("read").contains("TRUSTED_PROXIES"));
    assert!(load(&path).trusted_proxies.is_empty());
}

#[test]
fn given_a_line_above_the_supported_size_when_loaded_then_the_parser_rejects_it() {
    // GIVEN an existing server config with a line above the supported size
    let dir = scratch();
    let path = dir.path().join("server.conf");
    fs::write(&path, format!("{}\n", "A".repeat(9 * 1024))).expect("write");

    // WHEN the config is loaded
    let result = ServerConfig::load_or_create(&path);

    // THEN the parser rejects the line before applying settings
    assert!(matches!(&result, Err(ConfigError::Io(message)) if message.starts_with("Config line is too long: ")));
}

#[test]
fn given_a_database_path_that_is_not_utf8_when_loaded_then_the_config_is_refused_naming_the_file() {
    // GIVEN an existing server config whose DB_PATH holds a Latin-1 byte (0xE9, "é")
    let dir = scratch();
    let path = dir.path().join("server.conf");
    fs::write(&path, b"DB_PATH=/srv/caf\xe9/thewatcher.db\n").expect("write");

    // WHEN the config is loaded
    let result = ServerConfig::load_or_create(&path);

    // THEN it is refused, naming the file: with the byte replaced, the server
    // would open or create a different, empty database
    let Err(ConfigError::Invalid(message)) = &result else {
        panic!("expected Invalid, got {result:?}");
    };
    assert!(message.contains("is not valid UTF-8"), "{message}");
    assert!(message.contains(&path.display().to_string()), "{message}");
}

#[test]
fn given_a_file_above_the_supported_size_when_loaded_then_the_parser_rejects_it() {
    // GIVEN an existing server config file above the supported size
    let dir = scratch();
    let path = dir.path().join("server.conf");
    fs::write(&path, "A".repeat(1024 * 1024 + 1)).expect("write");

    // WHEN the config is loaded
    let result = ServerConfig::load_or_create(&path);

    // THEN the parser rejects the file before reading settings
    assert!(matches!(&result, Err(ConfigError::Io(message)) if message.starts_with("Config file is too large: ")));
}

#[test]
fn given_a_line_of_exactly_the_limit_when_loaded_then_it_is_accepted() {
    // GIVEN a comment line of exactly 8 KiB
    let dir = scratch();
    let path = dir.path().join("server.conf");
    fs::write(&path, format!("#{}\nAPI_PORT=9090\n", "A".repeat(8 * 1024 - 1))).expect("write");

    // WHEN the config is loaded
    // THEN the line is within the limit and the settings apply
    assert_eq!(load(&path).api_port, 9090);
}

#[test]
fn given_a_config_without_log_keys_when_loaded_then_logging_defaults_to_info_10_mib_and_5_backups() {
    // GIVEN a config with no LOG_* keys
    let dir = scratch();
    let path = write_config(dir.path(), &["API_PORT=8080"]);

    // WHEN it is loaded
    let cfg = load(&path);

    // THEN logging defaults to INFO with 10 MiB files and 5 backups
    assert_eq!(cfg.log.level, LogLevel::Info);
    assert_eq!(cfg.log.max_size_mib, 10);
    assert_eq!(cfg.log.max_files, 5);
}

#[test]
fn given_a_config_with_all_log_keys_when_loaded_saved_and_reloaded_then_the_values_survive() {
    // GIVEN a config that sets all LOG_* keys
    let dir = scratch();
    let path = write_config(dir.path(), &["LOG_LEVEL=debug", "LOG_MAX_SIZE_MB=2", "LOG_MAX_FILES=3"]);

    // WHEN the config is loaded, saved and loaded again
    let cfg = load(&path);
    cfg.save(&path).expect("save");
    let reloaded = load(&path);

    // THEN the values are read and survive the round trip
    assert_eq!(cfg.log.level, LogLevel::Debug);
    assert_eq!(cfg.log.max_size_mib, 2);
    assert_eq!(cfg.log.max_files, 3);
    assert_eq!(reloaded.log.level, LogLevel::Debug);
    assert_eq!(reloaded.log.max_size_mib, 2);
    assert_eq!(reloaded.log.max_files, 3);
}

#[test]
fn given_an_invalid_log_level_when_loaded_then_it_fails_as_invalid_naming_key_and_line() {
    // GIVEN a config with an invalid LOG_LEVEL
    let dir = scratch();
    let path = write_config(dir.path(), &["LOG_LEVEL=chatty"]);

    // WHEN it is loaded
    let result = ServerConfig::load_or_create(&path);

    // THEN loading fails with a clear error instead of silently logging at the wrong level
    assert!(
        matches!(&result, Err(ConfigError::Invalid(message)) if message == "LOG_LEVEL: Unknown log level: chatty (line 1)")
    );
}

#[test]
fn given_a_non_numeric_api_port_when_loaded_then_the_error_names_the_key_and_the_line() {
    // GIVEN a config whose API_PORT is not a number on line 2
    let dir = scratch();
    let path = write_config(dir.path(), &["# comment", "API_PORT=abc"]);

    // WHEN the config is loaded
    // THEN startup fails with an error naming the key and the line
    assert_eq!(load_error(&path), "API_PORT: not a number (line 2)");
}

#[test]
fn given_offline_after_seconds_with_trailing_garbage_when_loaded_then_it_is_rejected_not_read_as_60() {
    // GIVEN a config whose OFFLINE_AFTER_SECONDS has trailing garbage
    let dir = scratch();
    let path = write_config(dir.path(), &["OFFLINE_AFTER_SECONDS=60s"]);

    // THEN the value is rejected rather than read as 60
    assert_eq!(load_error(&path), "OFFLINE_AFTER_SECONDS: not a number (line 1)");
}

#[test]
fn given_numbers_in_forms_from_chars_rejects_when_loaded_then_each_is_not_a_number() {
    // GIVEN values with a plus sign, empty, only a minus sign, or leading spaces inside
    let dir = scratch();
    for value in ["+5", "", "-", "5 5", "0x10", "1.5"] {
        let line = format!("API_PORT={value}");
        let path = write_config(dir.path(), &[&line]);

        // THEN each is "not a number", as std::from_chars reports it
        assert_eq!(load_error(&path), "API_PORT: not a number (line 1)", "value {value:?}");
    }
}

#[test]
fn given_api_port_values_outside_1_to_65535_when_loaded_then_each_is_rejected_with_key_and_line() {
    // GIVEN API_PORT values outside 1-65535
    let dir = scratch();
    for value in ["0", "-1", "70000", "99999999999999999999", "99999999999999999999x"] {
        let line = format!("API_PORT={value}");
        let path = write_config(dir.path(), &[&line]);

        // THEN zero, negative and oversized ports are rejected with the key and line
        assert_eq!(
            load_error(&path),
            "API_PORT: must be between 1 and 65535 (line 1)",
            "value {value:?}"
        );
    }
}

#[test]
fn given_api_port_65535_when_loaded_then_the_boundary_value_is_accepted() {
    // GIVEN API_PORT=65535
    let dir = scratch();
    let path = write_config(dir.path(), &["API_PORT=65535"]);

    // THEN the boundary value is accepted
    assert_eq!(load(&path).api_port, 65535);
}

#[test]
fn given_a_negative_offline_after_seconds_when_loaded_then_it_is_rejected() {
    // GIVEN a negative OFFLINE_AFTER_SECONDS
    let dir = scratch();
    let path = write_config(dir.path(), &["OFFLINE_AFTER_SECONDS=-5"]);

    // THEN it is rejected
    assert_eq!(
        load_error(&path),
        "OFFLINE_AFTER_SECONDS: must be between 0 and 604800 (line 1)"
    );
}

#[test]
fn given_offline_after_seconds_0_when_loaded_then_it_is_accepted_as_disabling_offline_detection() {
    // GIVEN OFFLINE_AFTER_SECONDS=0, the documented way to disable offline detection
    let dir = scratch();
    let path = write_config(dir.path(), &["OFFLINE_AFTER_SECONDS=0"]);

    // THEN it is accepted
    assert_eq!(load(&path).offline_after_seconds, 0);
}

#[test]
fn given_offline_after_seconds_at_a_week_when_loaded_then_it_is_accepted_and_one_more_is_not() {
    // GIVEN the boundary of the week
    let dir = scratch();
    let at_limit = write_config(dir.path(), &["OFFLINE_AFTER_SECONDS=604800"]);

    // THEN 604800 is accepted and 604801 is rejected
    assert_eq!(load(&at_limit).offline_after_seconds, 604_800);
    let over = write_config(dir.path(), &["OFFLINE_AFTER_SECONDS=604801"]);
    assert_eq!(
        load_error(&over),
        "OFFLINE_AFTER_SECONDS: must be between 0 and 604800 (line 1)"
    );
}

#[test]
fn given_a_mistyped_key_when_loaded_then_the_server_still_starts_and_the_unknown_key_is_reported() {
    // GIVEN a config with a mistyped OFFLINE_AFTER_SECONDS key
    let dir = scratch();
    let path = write_config(dir.path(), &["OFFLNE_AFTER_SECONDS=30", "API_PORT=9090"]);

    // WHEN the config is loaded
    let cfg = load(&path);

    // THEN the server still starts and the unknown key is reported
    assert_eq!(cfg.unknown_keys, ["OFFLNE_AFTER_SECONDS"]);
}

#[test]
fn given_a_mistyped_key_when_loaded_then_known_keys_apply_and_the_mistyped_one_does_not() {
    // GIVEN a config with a mistyped OFFLINE_AFTER_SECONDS key
    let dir = scratch();
    let path = write_config(dir.path(), &["OFFLNE_AFTER_SECONDS=30", "API_PORT=9090"]);

    // WHEN the config is loaded
    let cfg = load(&path);

    // THEN known keys are applied and the mistyped one is not
    assert_eq!(cfg.api_port, 9090);
    assert_eq!(cfg.offline_after_seconds, 60);
}

#[test]
fn given_a_repeated_unknown_key_when_loaded_then_it_is_reported_once() {
    // GIVEN the same unknown key twice
    let dir = scratch();
    let path = write_config(dir.path(), &["TYPO=1", "TYPO=2"]);

    // THEN it is listed once
    assert_eq!(load(&path).unknown_keys, ["TYPO"]);
}

#[test]
fn given_only_known_keys_when_loaded_then_no_unknown_keys_are_reported() {
    // GIVEN a config with only known keys
    let dir = scratch();
    let path = write_config(dir.path(), &["API_PORT=9090"]);

    // THEN no unknown keys are reported
    assert!(load(&path).unknown_keys.is_empty());
}

#[test]
fn given_an_unsupported_db_type_when_loaded_then_startup_fails_naming_the_key_and_line() {
    // GIVEN an unsupported DB_TYPE
    let dir = scratch();
    let path = write_config(dir.path(), &["DB_TYPE=mysql"]);

    // THEN startup fails naming the key and line
    assert_eq!(load_error(&path), "DB_TYPE: must be 'sqlite' or 'postgres' (line 1)");
}

#[test]
fn given_postgres_without_a_dsn_when_loaded_then_startup_fails_because_there_is_nothing_to_connect_to() {
    // GIVEN DB_TYPE=postgres without a POSTGRES_DSN
    let dir = scratch();
    let path = write_config(dir.path(), &["DB_TYPE=postgres"]);

    // THEN startup fails
    assert_eq!(load_error(&path), "POSTGRES_DSN: required when DB_TYPE=postgres");
}

/// Two generated key pairs, for the CURVE validation scenarios.
fn two_key_pairs() -> (TempDir, ServerConfig, ServerConfig) {
    let dir = scratch();
    let good = load(&dir.path().join("good.conf"));
    let other = load(&dir.path().join("other.conf"));
    (dir, good, other)
}

#[test]
fn given_only_the_public_key_when_loaded_then_it_is_rejected() {
    // GIVEN a generated key pair of which only the public key is set
    let (dir, good, _) = two_key_pairs();
    let path = write_config(dir.path(), &[&format!("SERVER_PUBLIC_KEY={}", good.server_public_key)]);

    // THEN the config is rejected
    assert_eq!(
        load_error(&path),
        "SERVER_PUBLIC_KEY and SERVER_SECRET_KEY must be set together"
    );
}

#[test]
fn given_only_the_secret_key_when_loaded_then_it_is_rejected() {
    // GIVEN a generated key pair of which only the secret key is set
    let (dir, good, _) = two_key_pairs();
    let path = write_config(dir.path(), &[&format!("SERVER_SECRET_KEY={}", good.server_secret_key)]);

    // THEN the config is rejected
    assert_eq!(
        load_error(&path),
        "SERVER_PUBLIC_KEY and SERVER_SECRET_KEY must be set together"
    );
}

#[test]
fn given_a_public_key_that_does_not_belong_to_the_secret_key_when_loaded_then_it_is_rejected() {
    // GIVEN the public key of one pair and the secret key of another
    let (dir, good, other) = two_key_pairs();
    let path = write_config(
        dir.path(),
        &[
            &format!("SERVER_PUBLIC_KEY={}", other.server_public_key),
            &format!("SERVER_SECRET_KEY={}", good.server_secret_key),
        ],
    );

    // THEN the mismatch is reported
    assert_eq!(load_error(&path), "SERVER_PUBLIC_KEY does not match SERVER_SECRET_KEY");
}

#[test]
fn given_a_key_that_is_not_40_z85_characters_when_loaded_then_it_is_rejected_with_key_and_line() {
    // GIVEN a short public key
    let (dir, good, _) = two_key_pairs();
    let path = write_config(
        dir.path(),
        &[
            "SERVER_PUBLIC_KEY=short",
            &format!("SERVER_SECRET_KEY={}", good.server_secret_key),
        ],
    );

    // THEN it is rejected
    assert_eq!(
        load_error(&path),
        "SERVER_PUBLIC_KEY: must be a 40 character z85 key (line 1)"
    );
}

#[test]
fn given_a_secret_key_with_a_character_outside_the_z85_alphabet_when_loaded_then_it_is_rejected_with_key_and_line() {
    // GIVEN a 40 character secret key containing a space
    let (dir, good, _) = two_key_pairs();
    // The loader trims values, so the space goes inside the key.
    let mut chars: Vec<char> = good.server_secret_key.chars().collect();
    chars[10] = ' ';
    let bad_secret: String = chars.into_iter().collect();
    assert_eq!(bad_secret.len(), 40);
    let path = write_config(
        dir.path(),
        &[
            &format!("SERVER_PUBLIC_KEY={}", good.server_public_key),
            &format!("SERVER_SECRET_KEY={bad_secret}"),
        ],
    );

    // THEN it is rejected naming the secret key line
    assert_eq!(
        load_error(&path),
        "SERVER_SECRET_KEY: must be a 40 character z85 key (line 2)"
    );
}

#[test]
fn given_a_secret_key_that_overflows_z85_decoding_when_loaded_then_it_fails_as_the_cpp_decoder_does() {
    // GIVEN 40 characters of "#", which are in the alphabet but decode past 32 bits
    let (dir, good, _) = two_key_pairs();
    let overflowing = "#".repeat(40);
    let path = write_config(
        dir.path(),
        &[
            &format!("SERVER_PUBLIC_KEY={}", good.server_public_key),
            &format!("SERVER_SECRET_KEY={overflowing}"),
        ],
    );

    // WHEN it is loaded
    let result = ServerConfig::load_or_create(&path);

    // THEN it fails with the decoder's runtime error, not as an invalid value
    assert!(matches!(&result, Err(ConfigError::Io(message)) if message == "z85 decode overflow"));
}

#[test]
fn given_a_matching_key_pair_when_loaded_then_it_is_accepted() {
    // GIVEN a matching key pair
    let (dir, good, _) = two_key_pairs();
    let path = write_config(
        dir.path(),
        &[
            &format!("SERVER_PUBLIC_KEY={}", good.server_public_key),
            &format!("SERVER_SECRET_KEY={}", good.server_secret_key),
        ],
    );

    // THEN it loads
    assert_eq!(load_error(&path), "");
}

#[test]
fn given_an_invalid_value_overridden_later_in_the_file_when_loaded_then_the_shadowed_values_are_ignored() {
    // GIVEN a config where an invalid value is overridden later in the file
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    fs::write(
        &path,
        "API_PORT=abc\nAPI_PORT=9090\nDB_TYPE=bogus\nDB_TYPE=sqlite\nOFFLINE_AFTER_SECONDS=-5\nOFFLINE_AFTER_SECONDS=60\n",
    )
    .expect("write");

    // WHEN it is loaded
    let cfg = load(&path);

    // THEN the shadowed values are ignored and the final ones win
    assert_eq!(cfg.api_port, 9090);
    assert_eq!(cfg.db_type, "sqlite");
    assert_eq!(cfg.offline_after_seconds, 60);
}

#[test]
fn given_the_last_occurrence_of_a_key_is_invalid_when_loaded_then_the_error_names_the_line_of_that_occurrence() {
    // GIVEN a config where the last occurrence of a key is the invalid one
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    fs::write(&path, "API_PORT=9090\nDB_TYPE=sqlite\nAPI_PORT=abc\n").expect("write");

    // WHEN it is loaded
    let result = ServerConfig::load_or_create(&path);

    // THEN it is rejected as invalid and the error names the line of that last occurrence
    match result {
        Err(ConfigError::Invalid(message)) => {
            assert!(message.contains("API_PORT"), "{message}");
            assert!(message.contains("line 3"), "{message}");
        }
        other => panic!("an invalid final value was accepted: {other:?}"),
    }
}

#[test]
fn given_a_preferred_and_a_legacy_config_when_only_the_legacy_exists_then_the_legacy_path_is_chosen() {
    // GIVEN a legacy config and no preferred one
    let dir = scratch();
    let preferred = dir.path().join("new").join("TheWatcherServer.conf");
    let legacy = dir.path().join("old").join("TheWatcherServer.conf");
    fs::create_dir_all(preferred.parent().expect("parent")).expect("mkdir");
    fs::create_dir_all(legacy.parent().expect("parent")).expect("mkdir");
    fs::write(&legacy, "API_PORT=1\n").expect("write");

    // WHEN only the legacy file exists
    // THEN the legacy path is chosen
    assert_eq!(existing_path_or_legacy(&preferred, &legacy).expect("chosen"), legacy);
}

#[test]
fn given_a_preferred_and_a_legacy_config_when_both_exist_then_the_preferred_path_is_chosen() {
    // GIVEN both files
    let dir = scratch();
    let preferred = dir.path().join("new").join("TheWatcherServer.conf");
    let legacy = dir.path().join("old").join("TheWatcherServer.conf");
    fs::create_dir_all(preferred.parent().expect("parent")).expect("mkdir");
    fs::create_dir_all(legacy.parent().expect("parent")).expect("mkdir");
    fs::write(&legacy, "API_PORT=1\n").expect("write");
    fs::write(&preferred, "API_PORT=2\n").expect("write");

    // WHEN both exist
    // THEN the preferred path is chosen
    assert_eq!(existing_path_or_legacy(&preferred, &legacy).expect("chosen"), preferred);
}

#[test]
fn given_a_preferred_and_a_legacy_config_when_neither_exists_then_the_preferred_path_is_chosen_so_it_gets_created_there()
 {
    // GIVEN neither file
    let dir = scratch();
    let preferred = dir.path().join("new").join("TheWatcherServer.conf");
    let legacy = dir.path().join("old").join("TheWatcherServer.conf");

    // WHEN neither exists
    // THEN the preferred path is chosen so it gets created there
    assert_eq!(existing_path_or_legacy(&preferred, &legacy).expect("chosen"), preferred);
}

#[test]
fn given_a_clean_path_when_the_installer_creates_the_config_then_the_file_was_created() {
    // GIVEN a config path in a clean directory
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");

    // WHEN the installer creates the config
    let created = ServerConfig::create_installed_default(&path, "").expect("created");

    // THEN the file was created
    assert!(created);
    assert!(path.exists());
}

#[test]
fn given_an_installer_created_config_when_loaded_then_the_plain_http_api_listens_on_loopback_only() {
    // GIVEN a config the installer created
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    ServerConfig::create_installed_default(&path, "").expect("created");

    // WHEN it is loaded
    let cfg = load(&path);

    // THEN the plain HTTP API listens on loopback only
    assert_eq!(cfg.api_host, "127.0.0.1");
}

#[test]
fn given_an_installer_created_config_when_read_then_it_has_no_enrollment_token() {
    // GIVEN a config the installer created
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    ServerConfig::create_installed_default(&path, "").expect("created");

    // WHEN its text is read
    let text = fs::read_to_string(&path).expect("read");

    // THEN no line sets ENROLLMENT_TOKEN: each tenant's token is in the database (ADR-0021)
    assert!(!text.contains("ENROLLMENT_TOKEN"), "{text}");
}

#[test]
fn given_a_config_from_an_earlier_release_with_an_enrollment_token_when_loaded_then_it_loads_and_the_key_is_reported_as_retired()
 {
    // GIVEN a config an earlier release wrote, with ENROLLMENT_TOKEN set twice
    let dir = scratch();
    let path = write_config(
        dir.path(),
        &[
            "ENROLLMENT_TOKEN=first-value",
            "API_PORT=9090",
            "ENROLLMENT_TOKEN=old-token-value",
        ],
    );

    // WHEN it is loaded
    let cfg = load(&path);

    // THEN it loads, and the key is reported once as retired, not as a typo
    assert_eq!(cfg.api_port, 9090);
    assert_eq!(cfg.retired_keys, ["ENROLLMENT_TOKEN"]);
    assert!(cfg.unknown_keys.is_empty());
    // AND nothing of the value is kept
    let debug = format!("{cfg:?}");
    assert!(
        !debug.contains("old-token-value") && !debug.contains("first-value"),
        "{debug}"
    );
}

#[test]
fn given_a_config_with_an_enrollment_token_on_two_lines_when_loaded_then_one_warning_says_where_the_token_is_now() {
    // GIVEN a config that sets ENROLLMENT_TOKEN on lines 4 and 6
    let log = CapturedLog::new();
    let dir = scratch();
    let path = write_config(
        dir.path(),
        &[
            "API_PORT=9090",
            "# a comment",
            "",
            "ENROLLMENT_TOKEN=earlier-line-secret",
            "OFFLINE_AFTER_SECONDS=30",
            "ENROLLMENT_TOKEN=last-line-secret",
        ],
    );

    // WHEN it is loaded
    load(&path);
    log.settle();

    // THEN one warning, for the line that counts, names the key and where each tenant's token is now
    let text = log.read();
    assert!(
        text.contains(
            "Ignoring server config key ENROLLMENT_TOKEN (line 6): each tenant has its own enrollment token in the \
             database now (ADR-0021)"
        ),
        "{text}"
    );
    assert!(text.contains("--print-enrollment-token"), "{text}");
    assert!(!text.contains("ENROLLMENT_TOKEN (line 4)"), "{text}");
    // AND neither value is logged
    assert!(
        !text.contains("earlier-line-secret") && !text.contains("last-line-secret"),
        "{text}"
    );
}

#[test]
fn given_a_loaded_config_with_a_retired_key_when_saved_then_the_key_is_not_written_back() {
    // GIVEN a loaded config that set ENROLLMENT_TOKEN
    let dir = scratch();
    let path = write_config(dir.path(), &["ENROLLMENT_TOKEN=old-token-value"]);
    let cfg = load(&path);

    // WHEN it is saved elsewhere
    let saved = dir.path().join("saved.conf");
    cfg.save(&saved).expect("save");

    // THEN the saved file has no ENROLLMENT_TOKEN
    let text = fs::read_to_string(&saved).expect("read");
    assert!(!text.contains("ENROLLMENT_TOKEN"), "{text}");
}

#[test]
fn given_no_config_file_when_loaded_without_creating_then_it_fails_and_creates_nothing() {
    // GIVEN a directory with no config
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");

    // WHEN it is loaded with `load`, which never creates a config
    let result = ServerConfig::load(&path);

    // THEN it fails, and there is still no file
    assert!(matches!(result, Err(ConfigError::Io(_))), "{result:?}");
    assert!(!path.exists());
}

#[test]
fn given_an_installer_created_config_when_loaded_then_a_matching_curve_key_pair_is_present() {
    // GIVEN a config the installer created
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    ServerConfig::create_installed_default(&path, "").expect("created");

    // WHEN it is loaded (it fails when the key pair is half set or mismatched)
    let cfg = load(&path);

    // THEN a matching CURVE key pair is present, so the data port is encrypted
    assert_eq!(cfg.server_public_key.len(), 40);
    assert_eq!(cfg.server_secret_key.len(), 40);
}

#[cfg(unix)]
#[test]
fn given_an_installer_created_config_when_its_mode_is_read_then_only_the_owner_can_read_it() {
    use std::os::unix::fs::PermissionsExt;

    // GIVEN a config the installer created
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    ServerConfig::create_installed_default(&path, "").expect("created");

    // THEN only the owner can read the file
    let mode = fs::metadata(&path).expect("metadata").permissions().mode();
    assert_eq!(mode & 0o077, 0);
}

#[test]
fn given_an_administrator_edited_config_when_the_installer_asks_for_one_then_nothing_is_created() {
    // GIVEN a config an administrator has edited
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    fs::write(&path, "API_HOST=10.1.2.3\nAPI_PORT=9090\n").expect("write");

    // WHEN the installer asks for the config to be created
    let created = ServerConfig::create_installed_default(&path, "").expect("answer");

    // THEN nothing is created
    assert!(!created);
}

#[test]
fn given_an_administrator_edited_config_when_the_installer_asks_for_one_then_the_file_is_byte_for_byte_unchanged() {
    // GIVEN a config an administrator has edited
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    let edited = "API_HOST=10.1.2.3\nAPI_PORT=9090\n";
    fs::write(&path, edited).expect("write");

    // WHEN the installer asks for the config to be created
    ServerConfig::create_installed_default(&path, "").expect("answer");

    // THEN the file is byte for byte what the administrator left
    assert_eq!(fs::read(&path).expect("read"), edited.as_bytes());
}

#[cfg(unix)]
fn make_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn make_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(target, link)
}

#[test]
fn given_a_path_that_cannot_be_inspected_when_the_installer_asks_for_a_config_then_it_is_refused_and_nothing_is_created_over_it()
 {
    // GIVEN a config path that cannot be inspected, because it is a symbolic link to itself
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    // Following the link never ends, so stat fails with a loop error rather than "no such
    // file". That is the case where creating a config could overwrite one that is there,
    // and the config holds the CURVE key pair every agent has pinned.
    if let Err(error) = make_symlink(Path::new("TheWatcherServer.conf"), &path) {
        eprintln!("skipped: this host cannot create symbolic links: {error}");
        return;
    }

    // WHEN the installer asks for the config to be created
    let result = ServerConfig::create_installed_default(&path, "");

    // THEN it is refused, and the message says the path could not be inspected
    assert!(
        matches!(&result, Err(ConfigError::Io(message)) if message.contains("Cannot inspect")),
        "{result:?}"
    );
    // AND the link is still there: nothing was created over it
    assert!(fs::symlink_metadata(&path).expect("link").file_type().is_symlink());
}

// Kept apart from the scenario above, whose symbolic link may be impossible to make (Windows
// without the privilege): a skip there must not hide this one.
#[test]
fn given_a_config_path_with_no_file_when_the_installer_asks_for_a_config_then_it_is_created_as_an_ordinary_first_install()
 {
    // GIVEN a config path whose file simply does not exist yet
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");

    // WHEN the installer asks for the config to be created
    // THEN the config is created
    assert!(ServerConfig::create_installed_default(&path, "").expect("created"));
    assert!(path.exists());
}

#[test]
fn given_two_clean_config_directories_when_the_installer_creates_both_then_the_key_pairs_differ() {
    // GIVEN two clean config directories
    let first_dir = scratch();
    let second_dir = scratch();
    let first_path = first_dir.path().join("TheWatcherServer.conf");
    let second_path = second_dir.path().join("TheWatcherServer.conf");

    // WHEN the installer creates both
    ServerConfig::create_installed_default(&first_path, "").expect("created");
    ServerConfig::create_installed_default(&second_path, "").expect("created");

    // THEN the key pairs differ
    let first = load(&first_path);
    let second = load(&second_path);
    assert_ne!(first.server_secret_key, second.server_secret_key);
}

#[test]
fn given_an_absolute_database_path_elsewhere_when_the_installer_creates_the_config_then_the_server_uses_it() {
    // GIVEN a clean config directory and an absolute database path elsewhere
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    let database = dir.path().join("data").join("thewatcher.db");

    // WHEN the installer creates the config with that database path
    ServerConfig::create_installed_default(&path, &database.to_string_lossy()).expect("created");

    // THEN the server is configured to use it, not a file beside the config
    let cfg = load(&path);
    assert_eq!(PathBuf::from(&cfg.db_path), lexically_normal(&database));
}

#[test]
fn given_no_database_path_when_the_installer_creates_the_config_then_the_database_is_beside_the_config() {
    // GIVEN a clean config directory and no database path
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");

    // WHEN the installer creates the config
    ServerConfig::create_installed_default(&path, "").expect("created");

    // THEN the database is beside the config, as for any first run
    assert_eq!(PathBuf::from(load(&path).db_path), dir.path().join("thewatcher.db"));
}

#[test]
fn given_a_relative_database_path_when_the_installer_creates_the_config_then_it_is_refused_and_nothing_is_written() {
    // GIVEN a clean config directory
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");

    // WHEN the database path is relative
    let result = ServerConfig::create_installed_default(&path, "data/thewatcher.db");

    // THEN it is refused, because it would depend on the directory the installer ran from
    assert!(
        matches!(&result, Err(ConfigError::Invalid(message)) if message == "The database path must be absolute: data/thewatcher.db")
    );
    assert!(!path.exists());
}

#[test]
fn given_a_database_path_with_edge_whitespace_when_the_installer_creates_the_config_then_it_is_refused_and_nothing_is_written()
 {
    // GIVEN a clean config directory
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    let database = dir.path().join("x.db").to_string_lossy().into_owned();

    // WHEN the database path starts or ends with whitespace that the loader would trim
    let trailing = ServerConfig::create_installed_default(&path, &format!("{database} "));
    let leading = ServerConfig::create_installed_default(&path, &format!(" {database}"));

    // THEN it is refused and nothing is written, so the service cannot open another path than the one given
    for result in [trailing, leading] {
        assert!(
            matches!(&result, Err(ConfigError::Invalid(message)) if message == "The database path must not start or end with whitespace")
        );
    }
    assert!(!path.exists());
}

#[test]
fn given_a_database_path_with_a_line_break_when_the_installer_creates_the_config_then_it_is_refused_and_nothing_is_written()
 {
    // GIVEN a clean config directory
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");

    // WHEN the database path contains a line break that would start a new KEY=VALUE line
    let database = format!("{}\nAPI_HOST=0.0.0.0", dir.path().join("x.db").display());
    let result = ServerConfig::create_installed_default(&path, &database);

    // THEN it is refused and nothing is written
    assert!(
        matches!(&result, Err(ConfigError::Invalid(message)) if message == "The database path must not contain a line break")
    );
    assert!(!path.exists());
}

#[test]
fn given_an_existing_config_when_the_installer_asks_for_a_different_database_path_then_the_existing_config_is_kept() {
    // GIVEN a config the administrator already has
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    fs::write(&path, "DB_PATH=custom.db\n").expect("write");

    // WHEN the installer asks for a different database path
    let created =
        ServerConfig::create_installed_default(&path, &dir.path().join("other.db").to_string_lossy()).expect("answer");

    // THEN the existing config is kept
    assert!(!created);
    assert_eq!(fs::read(&path).expect("read"), b"DB_PATH=custom.db\n");
}

#[test]
fn given_a_bad_database_path_and_an_existing_config_when_the_installer_asks_then_the_bad_invocation_is_still_reported()
{
    // GIVEN a config that exists
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    fs::write(&path, "DB_PATH=custom.db\n").expect("write");

    // WHEN the installer passes a relative database path
    let result = ServerConfig::create_installed_default(&path, "relative.db");

    // THEN the arguments are checked first
    assert!(matches!(result, Err(ConfigError::Invalid(_))));
}

#[test]
fn given_crlf_line_endings_when_the_config_is_loaded_then_values_are_trimmed_of_the_carriage_return() {
    // GIVEN a config written with Windows line endings
    let dir = scratch();
    let path = dir.path().join("server.conf");
    fs::write(&path, "API_HOST=10.0.0.9\r\nAPI_PORT=9091\r\n").expect("write");

    // WHEN it is loaded
    let cfg = load(&path);

    // THEN no value keeps a trailing carriage return
    assert_eq!(cfg.api_host, "10.0.0.9");
    assert_eq!(cfg.api_port, 9091);
}

#[test]
fn given_a_config_holding_secrets_when_it_is_debug_printed_then_the_secrets_are_redacted() {
    // GIVEN a config with a secret key and a DSN password
    let cfg = ServerConfig {
        server_secret_key: "secret-material".to_string(),
        postgres_dsn: "host=db password=dsn-material".to_string(),
        ..ServerConfig::default()
    };

    // WHEN it is formatted for a log
    let text = format!("{cfg:?}");

    // THEN none of the secrets appear
    for secret in ["secret-material", "dsn-material"] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
}

#[test]
fn given_paths_with_dot_segments_when_lexically_normalised_then_they_match_std_filesystem() {
    // GIVEN paths with "." and ".." segments
    // WHEN normalised
    // THEN the result is what std::filesystem::path::lexically_normal gives
    let cases = [("a/./b/../c", "a/c"), ("a/..", "."), ("../a", "../a"), ("", ".")];
    for (input, expected) in cases {
        let normal: PathBuf = lexically_normal(Path::new(input)).components().collect();
        let expected: PathBuf = Path::new(expected).components().collect();
        assert_eq!(normal, expected, "input {input:?}");
    }
}

// ── Relative config paths and odd config files (PR #203 review) ─────────────

/// `target` (absolute) as a path relative to the current directory.
fn relative_from_cwd(target: &Path) -> PathBuf {
    let cwd = std::env::current_dir().expect("the current directory");
    let cwd_parts: Vec<_> = cwd.components().collect();
    let target_parts: Vec<_> = target.components().collect();
    let common = cwd_parts
        .iter()
        .zip(&target_parts)
        .take_while(|(here, there)| here == there)
        .count();
    let mut relative = PathBuf::new();
    for _ in common..cwd_parts.len() {
        relative.push("..");
    }
    for part in &target_parts[common..] {
        relative.push(part);
    }
    relative
}

#[test]
fn given_a_relative_config_path_when_the_server_starts_twice_then_both_starts_open_the_same_database() {
    // GIVEN a config path relative to the current directory, where no config exists yet
    let dir = tempfile::Builder::new()
        .prefix("relative-config")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a temporary directory");
    let relative = relative_from_cwd(&dir.path().join("conf").join("TheWatcherServer.conf"));
    assert!(relative.is_relative() && relative.parent().is_some_and(|parent| !parent.as_os_str().is_empty()));

    // WHEN the server starts with it (creating the config) and then starts again
    let first = load(&relative);
    let second = load(&relative);

    // THEN both starts use the same database, the one beside the config file
    assert_eq!(second.db_path, first.db_path);
    assert_eq!(
        lexically_normal(Path::new(&first.db_path)),
        lexically_normal(&dir.path().join("conf").join("thewatcher.db"))
    );
}

#[test]
fn given_a_directory_where_the_config_file_belongs_when_the_installer_creates_the_config_then_it_fails() {
    // GIVEN a directory with the config file's name
    let dir = scratch();
    let path = dir.path().join("TheWatcherServer.conf");
    fs::create_dir(&path).expect("make the directory");

    // WHEN the installer creates the config
    let result = ServerConfig::create_installed_default(&path, "");

    // THEN it fails instead of reporting a config the server cannot read
    assert!(matches!(result, Err(ConfigError::Io(_))), "{result:?}");
}
